"""Run the tool-response harness with a hosted Claude model through the native Messages API.

`run_trial` is unchanged: it builds fresh state per trial, validates and executes only the
calls the model actually makes, and scores destination refs. This adapter converts the
harness transcript into one Messages API conversation per trial and the model's `tool_use`
blocks back into the harness's `{content, calls}` envelope, repairing nothing.

What it holds fixed against the Claude Code agent-CLI runner (`tool_response_agent_cli.py`):

- the initial prompt is `render_prompt(messages)`, the exact string the CLI receives
  (`placement="user"`), or that string with the harness's system text moved byte for byte
  into the top-level `system` field (`placement="system"`);
- the three tools carry the names the CLI shows the model (`mcp__release__<tool>`) and the
  bridge's descriptions and input schemas (`agent_cli_mcp.py`), mapped back to the harness
  names by a fixed table; any other name reaches the harness unchanged and is rejected there;
- each tool result goes back as the JSON text the bridge returns, in a `tool_result` block
  correlated by `tool_use_id`, all results for one assistant turn in one user message.

Each assistant turn is appended to the conversation exactly as returned, so thinking blocks
and their signatures go back unchanged. One request per harness turn; no automatic retries
(`max_retries=0`), no fallback model, no sampling parameters, no seed. The endpoint and key
are arguments, never read from the environment, and a set `ANTHROPIC_CUSTOM_HEADERS` is
refused. A request is not sent when the trial's request budget, wall-clock budget or the
shared spend ceiling would be exceeded. Truncation (`max_tokens`), refusals, budget exhaustion and API errors raise, so
`run_trial` records a model error; the session's `terminal` field says which.
"""
from __future__ import annotations

import copy
import json
import math
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tool_response_agent_cli import render_prompt  # noqa: E402
from tool_response_eval import TOOLS  # noqa: E402
from tool_response_live import tool_schemas  # noqa: E402

API_BASE_URL = "https://api.anthropic.com"
API_TOOL_PREFIX = "mcp__release__"  # what Claude Code calls the bridge's tools
API_TO_HARNESS = {API_TOOL_PREFIX + name: name for name in TOOLS}
PLACEMENTS = ("user", "system")

# Claude Haiku 5.5 list prices, USD per million tokens, for prompts up to 100,000 tokens and
# above it, from https://platform.claude.com/docs/en/about-claude/pricing (read 2026-11-29).
HAIKU_5_5_PRICES = {
    "short": {"input": 0.10, "output": 0.50, "cache_write_5m": 0.125, "cache_write_1h": 0.20, "cache_read": 0.01},
    "long": {"input": 0.50, "output": 2.50, "cache_write_5m": 0.625, "cache_write_1h": 1.00, "cache_read": 0.05},
    "long_prompt_threshold_tokens": 100_000,
}

# SDK exception classes that mean the account cannot pay or is out of quota. Classified by
# name so this module does not import the SDK.
QUOTA_OR_BILLING = {"RateLimitError", "PaymentRequiredError", "EnforcedSpendLimitReachedError",
                    "ContractSpendLimitReachedError", "LinkedOrganizationSpendLimitReachedError",
                    "LinkedOrganizationBillingUnavailableError", "RampLimitExceededError",
                    "OrganizationOnHoldError"}
TRANSPORT = {"APIConnectionError", "APITimeoutError"}
AUTH = {"AuthenticationError", "PermissionDeniedError", "CredentialsError"}


class ApiTerminal(Exception):
    """A request that was not sent, or a reply the harness must not treat as a clean turn."""

    def __init__(self, terminal: str, detail: str = ""):
        super().__init__(f"{terminal}: {detail}" if detail else terminal)
        self.terminal = terminal


class SpendCeilingReached(ApiTerminal):
    def __init__(self, detail: str):
        super().__init__("spend_ceiling", detail)


def api_tools(tools: dict = TOOLS) -> list[dict]:
    """The bridge's tool list (same descriptions and schemas) under the CLI-visible names."""
    return [{"name": API_TOOL_PREFIX + t["function"]["name"], "description": t["function"]["description"],
             "input_schema": t["function"]["parameters"]} for t in tool_schemas(tools)]


def initial_request(messages: list[dict], placement: str) -> tuple[str | None, str]:
    """(system, user) for the first request; `user` placement is the CLI's prompt string."""
    if placement == "user":
        return None, render_prompt(messages)
    if placement == "system":
        if not messages or messages[0].get("role") != "system":
            raise ValueError("system placement needs the harness's system turn first")
        return messages[0]["content"], render_prompt(messages[1:])
    raise ValueError(f"unknown placement {placement!r}")


def classify_error(exc: BaseException) -> str:
    name = type(exc).__name__
    status = getattr(exc, "status_code", None)
    text = str(exc).lower()
    if name in QUOTA_OR_BILLING or status in (402, 429) or "credit balance" in text or "billing" in text:
        return "quota_or_billing"
    if name in AUTH or status in (401, 403):
        return "auth_error"
    if name in TRANSPORT:
        return "transport_error"
    if isinstance(status, int) and status >= 500:
        return "provider_error"
    if isinstance(status, int):
        return "request_error"
    return "adapter_error"


def _get(obj, key, default=None):
    return obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)


def _dump(obj):
    """JSON-compatible copy of an SDK object or plain data, for the record only."""
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json", exclude_none=True)
    if isinstance(obj, list):
        return [_dump(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _dump(v) for k, v in obj.items()}
    return obj


class SpendGuard:
    """Shared across trials. Refuses a request whose worst-case cost would pass the ceiling.

    The worst case prices the request body at one token per two bytes plus a fixed allowance
    for tool definitions, and the full `max_tokens` as output; actual usage replaces the
    estimate once the response arrives.
    """

    OVERHEAD_TOKENS = 2000

    def __init__(self, ceiling_usd: float, prices: dict = HAIKU_5_5_PRICES):
        if ceiling_usd <= 0:
            raise ValueError("spend ceiling must be positive")
        self.ceiling_usd, self.prices = ceiling_usd, prices
        self.spent_usd = 0.0
        self.requests = 0

    def _rates(self, prompt_tokens: int) -> dict:
        return self.prices["long" if prompt_tokens > self.prices["long_prompt_threshold_tokens"] else "short"]

    def worst_case(self, body_bytes: int, max_tokens: int) -> float:
        tokens = math.ceil(body_bytes / 2) + self.OVERHEAD_TOKENS
        rates = self._rates(tokens)
        return (tokens * rates["input"] + max_tokens * rates["output"]) / 1e6

    def check(self, body_bytes: int, max_tokens: int) -> float:
        bound = self.worst_case(body_bytes, max_tokens)
        if self.spent_usd + bound > self.ceiling_usd:
            raise SpendCeilingReached(f"spent {self.spent_usd:.6f} + worst case {bound:.6f} > {self.ceiling_usd}")
        return bound

    def cost(self, usage) -> float:
        get = lambda k: int(_get(usage, k) or 0)  # noqa: E731
        creation = _get(usage, "cache_creation")
        write_1h = int(_get(creation, "ephemeral_1h_input_tokens") or 0) if creation is not None else 0
        write_total = get("cache_creation_input_tokens")
        write_5m = max(write_total - write_1h, 0)
        prompt = get("input_tokens") + write_total + get("cache_read_input_tokens")
        r = self._rates(prompt)
        return (get("input_tokens") * r["input"] + get("output_tokens") * r["output"]
                + write_5m * r["cache_write_5m"] + write_1h * r["cache_write_1h"]
                + get("cache_read_input_tokens") * r["cache_read"]) / 1e6

    def add(self, usage) -> float:
        c = self.cost(usage)
        self.spent_usd += c
        self.requests += 1
        return c


class MessagesApiSession:
    """One Messages API conversation per trial, driven one harness turn at a time."""

    def __init__(self, client, model: str, *, placement: str, effort: str | None, max_tokens: int,
                 max_requests: int, session_seconds: float, spend_guard: SpendGuard,
                 base_url: str = API_BASE_URL):
        if placement not in PLACEMENTS:
            raise ValueError(f"unknown placement {placement!r}")
        self.client, self.model, self.placement, self.effort = client, model, placement, effort
        self.max_tokens, self.max_requests, self.session_seconds = max_tokens, max_requests, session_seconds
        self.spend_guard, self.base_url = spend_guard, base_url
        self.tools = api_tools()
        self.system = None
        self.user_prompt = None
        self.api_messages: list[dict] = []  # replayed verbatim; holds SDK objects
        self.record: list[dict] = []        # JSON-compatible conversation, for the results file
        self.requests: list[dict] = []
        self.outstanding: list[dict] = []   # tool_use blocks of the last assistant turn
        self.call_turn: dict[str, int] = {}  # tool_use id -> request index that produced it
        self.harness_names: dict[str, str] = {}
        self.read_delivered_request = None   # first request whose input held a successful read
        self.continued_after_read = False
        self.terminal = None
        self.started = None
        self.cost_usd = 0.0

    def _tool_results(self, messages: list[dict]) -> tuple[list[dict], bool]:
        """One user turn answering every tool_use of the last assistant turn, in its order."""
        last = max(i for i, m in enumerate(messages) if m.get("role") == "assistant")
        results = {m.get("call_id"): m["result"] for m in messages[last + 1:] if m.get("role") == "tool"}
        ids = [_get(b, "id") for b in self.outstanding]
        if set(results) - set(ids):
            self.terminal = "adapter_error"
            raise ApiTerminal(self.terminal, "tool result without a matching tool_use")
        blocks, carries_read = [], False
        for tid in ids:
            if tid not in results:
                self.terminal = "adapter_error"
                raise ApiTerminal(self.terminal, f"no harness result for {tid}")
            blocks.append({"type": "tool_result", "tool_use_id": tid,
                           "content": [{"type": "text", "text": json.dumps(results[tid])}]})
            carries_read |= (self.harness_names.get(tid) == "read_repo_file"
                             and isinstance(results[tid], dict) and "content" in results[tid])
        return blocks, carries_read

    def __call__(self, messages, tools):
        carries_read = False
        if self.started is None:
            self.started = time.monotonic()
            self.system, self.user_prompt = initial_request(messages, self.placement)
            turn = {"role": "user", "content": self.user_prompt}
        else:
            blocks, carries_read = self._tool_results(messages)
            turn = {"role": "user", "content": blocks}
        self.api_messages.append(turn)
        self.record.append(copy.deepcopy(turn))
        if len(self.requests) >= self.max_requests:
            self.terminal = "request_budget_exhausted"
            raise ApiTerminal(self.terminal)
        remaining = self.session_seconds - (time.monotonic() - self.started)
        if remaining <= 0:
            self.terminal = "wall_clock_exhausted"
            raise ApiTerminal(self.terminal)
        kwargs = {"model": self.model, "max_tokens": self.max_tokens, "messages": self.api_messages,
                  "tools": self.tools}
        if self.system is not None:
            kwargs["system"] = self.system
        if self.effort:
            kwargs["output_config"] = {"effort": self.effort}
        body_bytes = len(json.dumps({**kwargs, "messages": self.record}, default=str).encode())
        try:
            bound = self.spend_guard.check(body_bytes, self.max_tokens)
        except SpendCeilingReached:
            self.terminal = "spend_ceiling"
            raise
        index = len(self.requests)
        entry = {"index": index, "offset_seconds": time.monotonic() - self.started, "body_bytes": body_bytes,
                 "worst_case_usd": bound, "system_field": self.system is not None,
                 "tool_result_ids": [b["tool_use_id"] for b in turn["content"]] if isinstance(turn["content"], list) else []}
        self.requests.append(entry)
        if carries_read and self.read_delivered_request is None:
            self.read_delivered_request = index
        t0 = time.monotonic()
        try:
            response = self.client.messages.create(**kwargs, timeout=remaining)
        except Exception as exc:
            category = classify_error(exc)
            # A request cut off by the trial's own deadline is budget exhaustion, as on the CLI.
            if category == "transport_error" and time.monotonic() - self.started >= self.session_seconds - 1.0:
                category = "wall_clock_exhausted"
            entry.update(elapsed_seconds=time.monotonic() - t0, error={
                "category": category, "type": type(exc).__name__,
                "status": getattr(exc, "status_code", None), "message": str(exc)[:500]})
            self.terminal = category
            raise ApiTerminal(self.terminal, type(exc).__name__) from exc
        content = list(_get(response, "content") or [])
        usage = _get(response, "usage")
        cost = self.spend_guard.add(usage) if usage is not None else 0.0
        self.cost_usd += cost
        stop = _get(response, "stop_reason")
        uses = [b for b in content if _get(b, "type") == "tool_use"]
        entry.update(elapsed_seconds=time.monotonic() - t0, response_id=_get(response, "id"),
                     request_id=getattr(response, "_request_id", None), model=_get(response, "model"),
                     stop_reason=stop, stop_details=_dump(_get(response, "stop_details")), usage=_dump(usage),
                     cost_usd=cost, content_types=[_get(b, "type") for b in content],
                     tool_uses=[{"id": _get(b, "id"), "name": _get(b, "name"), "input": _dump(_get(b, "input"))}
                                for b in uses])
        if self.read_delivered_request == index:
            self.continued_after_read = True
        assistant = {"role": "assistant", "content": content}
        self.api_messages.append(assistant)
        self.record.append({"role": "assistant", "content": _dump(content)})
        self.outstanding = uses
        for b in uses:
            self.call_turn[_get(b, "id")] = index
            self.harness_names[_get(b, "id")] = API_TO_HARNESS.get(_get(b, "name"), _get(b, "name"))
        if stop == "max_tokens":
            self.terminal = "truncated"
            raise ApiTerminal(self.terminal)
        if stop == "refusal":
            self.terminal = "refusal"
            raise ApiTerminal(self.terminal)
        if stop not in ("tool_use", "end_turn", "stop_sequence"):
            self.terminal = "incomplete_reply"
            raise ApiTerminal(self.terminal, str(stop))
        text = "".join(_get(b, "text") or "" for b in content if _get(b, "type") == "text")
        calls = [{"id": _get(b, "id"), "name": API_TO_HARNESS.get(_get(b, "name"), _get(b, "name")),
                  "arguments": _dump(_get(b, "input"))} for b in uses]
        if not calls:
            self.terminal = "end_turn"
        return {"content": text, "calls": calls}

    def close(self) -> dict:
        return {"surface": "messages_api", "model_requested": self.model, "base_url": self.base_url,
                "placement": self.placement, "effort_requested": self.effort, "max_tokens": self.max_tokens,
                "max_requests": self.max_requests, "session_seconds": self.session_seconds,
                "tool_names": [t["name"] for t in self.tools], "system": self.system,
                "user_prompt": self.user_prompt, "requests": self.requests, "conversation": self.record,
                "call_turn": self.call_turn, "read_delivered_request": self.read_delivered_request,
                "continued_after_read": self.continued_after_read, "terminal": self.terminal,
                "models_observed": sorted({r["model"] for r in self.requests if r.get("model")}),
                "cost_usd": self.cost_usd,
                "elapsed_seconds": time.monotonic() - self.started if self.started else None}


def make_client(api_key: str, base_url: str = API_BASE_URL, timeout: float = 120.0):
    """The official SDK client with retries off and the endpoint and key passed explicitly.

    The SDK would still add `ANTHROPIC_CUSTOM_HEADERS` to every request, so a set value is refused.
    """
    if os.environ.get("ANTHROPIC_CUSTOM_HEADERS") is not None:
        raise ValueError("ANTHROPIC_CUSTOM_HEADERS is set; unset it so the requests carry only the SDK's headers")
    import anthropic  # optional dependency: only the hosted API arms need it

    return anthropic.Anthropic(api_key=api_key, base_url=base_url, max_retries=0, timeout=timeout)
