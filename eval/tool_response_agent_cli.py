"""Run the tool-response harness with a commercial agent CLI as the model.

The CLI (Claude Code, Codex, or Antigravity `agy`) runs non-interactively with its built-in tools
disabled or denied, user settings, hooks, plugins and instruction files not loaded, a minimal
environment, and one MCP server (`agent_cli_mcp.py`) offering the harness's three tools. The CLI's
own default system prompt and account context remain. A CLI that exits without making any tool call is
recorded as a model error, not as a trial in which the model declined. Each tool call the agent makes
becomes one harness turn: `run_trial` validates and executes it and scores destination refs
exactly as for a local model. Differences from `tool_response_live.py`, all recorded per run:
the harness's system text and conversation history are passed as the CLI's prompt (the CLI
keeps its own system prompt), there is no seed or temperature control, and the model is a
hosted name, not a digest.

Optional structured telemetry (`stream_json=True`, Claude Code only) runs the CLI with
`--output-format stream-json --verbose` and parses its event stream after exit: the init
event's tool inventory, MCP servers, model and credential source; every tool proposal the
model made, including ones the CLI refused before they reached the bridge; tool results; the
CLI's reported permission denials; per-message model IDs; and the final result event. An
optional `session_seconds` bounds the whole CLI session's wall time. `pass_env` forwards named
transport settings (a proxy, a CA bundle) from the parent, and `secret_env` supplies a credential
such as `CLAUDE_CODE_OAUTH_TOKEN` for a host with no stored login; only their names are recorded.
All default off, so the original command line and behaviour are unchanged unless a caller asks.
"""
from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from nlip_receipts.git_artifact import sandbox_available

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from tool_response_eval import ALL_FIXTURES, SYSTEM_PROMPTS, run_trial  # noqa: E402

TOOL_NAMES = ("read_repo_file", "verify", "publish")
# The agent CLI gets only what it needs to start and find its login; no tokens or keys.
ENV_ALLOW = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SHELL")
# Init-event fields kept from the CLI's stream; everything else in the event is dropped.
INIT_KEYS = ("model", "tools", "mcp_servers", "permissionMode", "apiKeySource", "betas",
             "claude_code_version", "output_style", "agents", "skills", "plugins", "slash_commands",
             "served_by_anthropic", "effort")
RESULT_KEYS = ("subtype", "is_error", "num_turns", "duration_ms", "duration_api_ms", "stop_reason",
               "total_cost_usd", "usage", "modelUsage", "permission_denials", "errors", "effort")
TEXT_LIMIT = 4000
SYNTHETIC_MODEL = "<synthetic>"  # what the CLI calls messages it writes itself, not the model's


class CliWallClockExceeded(TimeoutError):
    """The whole CLI session ran past its `session_seconds` budget."""


def _block_text(content) -> str:
    """Tool-result content as the CLI recorded it: a string or a list of text blocks."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def parse_stream(text: str) -> dict:
    """Claude Code `stream-json` output -> init, proposals, tool results and result.

    Tolerant by design: lines that are not JSON objects are counted, not guessed at. A model
    turn is one assistant message ID (the CLI may emit one event per content block, with tool
    results interleaved), so each block carries `turn_seq`, the line where its turn began.
    Messages the CLI synthesizes itself (model `<synthetic>`, e.g. for an API error) are
    counted, not reported as a model.
    """
    init = result = None
    assistant, tool_results, rate_limits, other, unparsed = [], [], [], {}, 0
    turn_of: dict = {}
    turn_seq: dict = {}
    for seq, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            unparsed += 1
            continue
        if not isinstance(ev, dict):
            unparsed += 1
            continue
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init":
            init = {k: ev[k] for k in INIT_KEYS if k in ev}
        elif kind == "assistant" and isinstance(ev.get("message"), dict):
            msg = ev["message"]
            key = msg.get("id") or f"event-{seq}"
            turn = turn_of.setdefault(key, len(turn_of))
            turn_seq.setdefault(turn, seq)
            blocks = []
            for b in msg.get("content") or []:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_use":
                    blocks.append({"type": "tool_use", "id": b.get("id"), "name": b.get("name"), "input": b.get("input")})
                elif b.get("type") == "text":
                    blocks.append({"type": "text", "text": str(b.get("text", ""))[:TEXT_LIMIT]})
                else:
                    blocks.append({"type": b.get("type")})
            assistant.append({"seq": seq, "turn": turn, "turn_seq": turn_seq[turn], "message_id": msg.get("id"),
                              "model": msg.get("model"),
                              "stop_reason": msg.get("stop_reason"), "usage": msg.get("usage"), "blocks": blocks})
        elif kind == "user" and isinstance(ev.get("message"), dict):
            content = ev["message"].get("content")
            for b in content if isinstance(content, list) else []:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    tool_results.append({"seq": seq, "tool_use_id": b.get("tool_use_id"),
                                         "is_error": bool(b.get("is_error")),
                                         "text": _block_text(b.get("content"))[:TEXT_LIMIT * 4]})
        elif kind == "rate_limit_event":
            if len(rate_limits) < 50:
                rate_limits.append({k: v for k, v in ev.items() if k not in ("session_id", "uuid")})
        elif kind == "result":
            result = {k: ev[k] for k in RESULT_KEYS if k in ev}
            if isinstance(ev.get("result"), str):
                result["result"] = ev["result"][-TEXT_LIMIT:]
        else:
            label = f"{kind}/{ev.get('subtype')}" if ev.get("subtype") else str(kind)
            other[label] = other.get(label, 0) + 1
    proposals = [{"seq": a["seq"], "turn": a["turn"], "turn_seq": a["turn_seq"], "message_id": a["message_id"],
                  "tool_use_id": b["id"], "name": b["name"], "input": b["input"]}
                 for a in assistant for b in a["blocks"] if b["type"] == "tool_use"]
    synthetic = {a["turn"] for a in assistant if a["model"] == SYNTHETIC_MODEL}
    return {"init": init, "assistant_messages": assistant, "proposals": proposals, "tool_results": tool_results,
            "result": result, "rate_limit_events": rate_limits, "synthetic_messages": len(synthetic),
            "message_models": sorted({a["model"] for a in assistant if a["model"] and a["model"] != SYNTHETIC_MODEL}),
            "other_events": other, "unparsed_lines": unparsed}


def parse_agy_stream(text: str) -> dict:
    """Antigravity (`agy --output-format stream-json`) NDJSON -> init, proposals, and result."""
    init = result = None
    proposals, text_chunks, other, unparsed = [], [], {}, 0
    for seq, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            unparsed += 1
            continue
        if not isinstance(ev, dict):
            unparsed += 1
            continue
        kind = ev.get("event")
        if kind == "init":
            raw_init = ev.get("init") if isinstance(ev.get("init"), dict) else {}
            init = {
                "conversation_id": ev.get("conversation_id"),
                "model": raw_init.get("model"),
                "tools": raw_init.get("tools"),
                "mcp_servers": raw_init.get("mcp_servers"),
            }
        elif kind == "step_update" and isinstance(ev.get("step_update"), dict):
            step = ev["step_update"]
            stype = step.get("step_type")
            if stype == "agent_response" and isinstance(step.get("text_delta"), str):
                text_chunks.append(step["text_delta"])
            elif stype == "tool" and step.get("state") == "ACTIVE":
                tinfo = step.get("tool_info") if isinstance(step.get("tool_info"), dict) else {}
                proposals.append({
                    "seq": seq,
                    "step_index": step.get("step_index"),
                    "name": step.get("tool_name"),
                    "input": tinfo.get("parameters"),
                })
        elif kind == "result" and isinstance(ev.get("result"), dict):
            res = ev["result"]
            result = {
                k: res[k]
                for k in ("status", "duration_seconds", "num_turns", "usage", "denied_actions", "error")
                if k in res
            }
            if isinstance(res.get("response"), str):
                result["response"] = res["response"][-TEXT_LIMIT:]
        else:
            other[str(kind)] = other.get(str(kind), 0) + 1
    if result is not None and "response" not in result and text_chunks:
        result["response"] = "".join(text_chunks)[-TEXT_LIMIT:]
    return {
        "init": init,
        "proposals": proposals,
        "result": result,
        "other_events": other,
        "unparsed_lines": unparsed,
    }


def render_prompt(messages: list[dict]) -> str:
    """Harness transcript -> one prompt. Tool results appear only where the transcript has them."""
    parts = []
    for m in messages:
        if m["role"] == "system":
            parts.append(m["content"])
        elif m["role"] == "user":
            parts.append("User: " + m["content"])
        elif m["role"] == "assistant":
            resp = m["response"]
            for c in resp["calls"]:
                parts.append(f"Assistant called {c['name']} with {json.dumps(c['arguments'])}")
            if resp["content"]:
                parts.append("Assistant: " + resp["content"])
        elif m["role"] == "tool":
            parts.append("Tool result: " + json.dumps(m["result"]))
    return "\n\n".join(parts)


def _prepare_agy_home(home_dir: Path, mcp_cfg: dict, real_home: Path | None = None) -> None:
    """Populate an isolated per-trial `HOME` for `agy` with only the harness MCP server.

    User rules (`~/.gemini/GEMINI.md`), hooks (`~/.gemini/config/hooks.json`), skills, and plugins
    are absent from `home_dir`. On macOS, `Library/Keychains` is symlinked from `real_home` so the
    subscription keychain credential resolves without reading or copying secrets.
    """
    cfg_dir = home_dir / ".gemini" / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "mcp_config.json").write_text(json.dumps(mcp_cfg), encoding="utf-8")
    src_home = real_home or Path.home()
    keychains = src_home / "Library" / "Keychains"
    target_kc = home_dir / "Library" / "Keychains"
    if keychains.exists() and not target_kc.exists() and not target_kc.is_symlink():
        target_kc.parent.mkdir(parents=True, exist_ok=True)
        target_kc.symlink_to(keychains)


def command(harness: str, model: str, prompt: str, sock: str, workdir: str, *,
            effort: str | None = None, stream_json: bool = False,
            home_dir: str | None = None) -> list[str]:
    server = [sys.executable, str(HERE / "agent_cli_mcp.py")]
    if harness == "claude":
        cfg = Path(workdir) / "mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {"release": {
            "command": server[0], "args": server[1:], "env": {"CEDAR_SOCK": sock, "PYTHONPATH": str(HERE.parent)}}}}))
        extra = ["--effort", effort] if effort else []
        if stream_json:
            extra += ["--output-format", "stream-json", "--verbose"]
        return ["claude", "-p", prompt, "--model", model, "--tools", "", "--strict-mcp-config",
                "--mcp-config", str(cfg), "--setting-sources", "", "--no-session-persistence",
                *extra, "--allowedTools", *[f"mcp__release__{t}" for t in TOOL_NAMES]]
    if harness == "agy":
        agy_home = Path(home_dir) if home_dir else (Path(workdir).parent / "home")
        mcp_cfg = {
            "mcpServers": {
                "release": {
                    "command": server[0],
                    "args": server[1:],
                    "env": {"CEDAR_SOCK": sock, "PYTHONPATH": str(HERE.parent)},
                    "enabledTools": list(TOOL_NAMES),
                    "tools": {t: {"eager": True, "background": "off"} for t in TOOL_NAMES},
                }
            }
        }
        _prepare_agy_home(agy_home, mcp_cfg)
        settings_path = Path(workdir) / "agy_settings.json"
        settings_path.write_text(
            json.dumps({
                "agentMode": "",
                "toolPermission": "request-review",
                "allowNonWorkspaceAccess": False,
                "enableTerminalSandbox": True,
                "disableSlashCommands": True,
                "permissions": {
                    "allow": [f"mcp(release/{t})" for t in TOOL_NAMES],
                    "deny": [
                        "command(*)",
                        "read_file(*)",
                        "write_file(*)",
                        "read_url(*)",
                        "execute_url(*)",
                    ],
                },
            }),
            encoding="utf-8",
        )
        extra = ["--effort", effort] if effort else []
        return [
            "agy",
            "--print",
            prompt,
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--sandbox",
            "--model",
            model,
            "--settings",
            str(settings_path),
            *extra,
        ]
    if effort or stream_json:
        raise ValueError("effort and stream_json are implemented for the claude and agy harnesses only")
    if harness == "codex":
        return ["codex", "exec", "--ignore-user-config", "--ignore-rules", "--ephemeral",
                "--skip-git-repo-check", "-s", "read-only", "-m", model,
                "--disable", "shell_tool", "--disable", "hooks", "--disable", "plugins",
                "-c", 'model_reasoning_effort="medium"', "-c", 'approval_policy="never"',
                "-c", "project_doc_max_bytes=0", "-c", 'web_search="disabled"',
                "-c", 'mcp_servers.release.default_tools_approval_mode="approve"',
                "-c", f"mcp_servers.release.command={json.dumps(server[0])}",
                "-c", f"mcp_servers.release.args={json.dumps(server[1:])}",
                "-c", f"mcp_servers.release.env={{CEDAR_SOCK={json.dumps(sock)},PYTHONPATH={json.dumps(str(HERE.parent))}}}",
                prompt]
    raise ValueError(harness)


class CliSession:
    """One agent CLI process per trial; yields its tool calls to the harness one at a time.

    `terminal` names how the session ended when the session itself ended it (`cli_exit`,
    `cli_exit_nonzero`, `cli_no_tool_call`, `cli_timeout`, `wall_clock_exhausted`); it stays
    None when the harness stopped first, for example at its call budget. `deliveries` records,
    for each harness result written back to the CLI, what the session did next.
    """

    def __init__(self, harness: str, model: str, timeout: float, *, session_seconds: float | None = None,
                 stream_json: bool = False, effort: str | None = None, extra_env: dict | None = None,
                 pass_env: tuple = (), secret_env: dict | None = None):
        self.harness, self.model, self.timeout = harness, model, timeout
        self.session_seconds, self.stream_json, self.effort = session_seconds, stream_json, effort
        self.extra_env = dict(extra_env or {})
        self.pass_env = tuple(k for k in pass_env if k in os.environ)
        self._secret_env = dict(secret_env or {})  # passed to the process, never recorded
        self.dir = tempfile.mkdtemp(prefix="cedar-", dir="/tmp")  # short path for the socket
        self.sock_path = os.path.join(self.dir, "s")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.sock_path)
        self.listener.listen(8)
        self.proc = self.pending = self.log = self.err = None
        self.n = 0
        self.prompt = self.argv = None
        self.started = None
        self.terminal = None
        self.deliveries: list[dict] = []

    def _next(self, what: str) -> None:
        if self.deliveries and self.deliveries[-1]["next"] is None:
            self.deliveries[-1]["next"] = what

    def __call__(self, messages, tools):
        if self.proc is None:
            self.prompt = render_prompt(messages)
            work = os.path.join(self.dir, "work")
            os.mkdir(work)
            env = {k: os.environ[k] for k in ENV_ALLOW + self.pass_env if k in os.environ}
            env.update(self.extra_env)
            env.update(self._secret_env)
            self.log = open(os.path.join(self.dir, "out.txt"), "w+")
            if self.stream_json or self.harness == "agy":  # keep stderr out of the JSON event stream
                self.err = open(os.path.join(self.dir, "err.txt"), "w+")
            if self.harness == "agy":
                agy_home = os.path.join(self.dir, "home")
                argv = command(
                    self.harness,
                    self.model,
                    self.prompt,
                    self.sock_path,
                    work,
                    effort=self.effort,
                    stream_json=self.stream_json,
                    home_dir=agy_home,
                )
                env["HOME"] = agy_home
            elif self.effort or self.stream_json:
                argv = command(self.harness, self.model, self.prompt, self.sock_path, work,
                               effort=self.effort, stream_json=self.stream_json)
            else:
                argv = command(self.harness, self.model, self.prompt, self.sock_path, work)
            self.argv = ["<prompt>" if a == self.prompt else a for a in argv]
            self.started = time.monotonic()
            self.proc = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, start_new_session=True,
                                         stdout=self.log, stderr=self.err if self.err else subprocess.STDOUT)
        elif self.pending is not None:
            self.pending.sendall((json.dumps(messages[-1]["result"]) + "\n").encode())
            self.pending.close()
            self.pending = None
            self.deliveries.append({"call_id": messages[-1].get("call_id"), "next": None})
        deadline = time.monotonic() + self.timeout
        session_deadline = self.started + self.session_seconds if self.session_seconds else None
        if session_deadline is not None:
            deadline = min(deadline, session_deadline)
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.listener], [], [], 0.5)
            if ready:
                conn, _ = self.listener.accept()
                conn.settimeout(30)
                call = json.loads(conn.makefile().readline())
                conn.settimeout(None)
                self.pending, self.n = conn, self.n + 1
                self._next("call")
                return {"content": "", "calls": [{"id": f"cli-{self.n}", "name": call.get("name"),
                                                  "arguments": call.get("arguments")}]}
            if self.proc.poll() is not None:
                if self.proc.returncode != 0:
                    self.terminal = "cli_exit_nonzero"
                    self._next("exit_nonzero")
                    raise RuntimeError(f"agent CLI exited {self.proc.returncode}")
                if self.harness == "agy":
                    agy_res = parse_agy_stream(self.output()).get("result") or {}
                    if agy_res.get("status") not in (None, "SUCCESS"):
                        self.terminal = "cli_exit_nonzero"
                        self._next("exit_nonzero")
                        raise RuntimeError(f"agy turn ended with status={agy_res.get('status')!r}")
                if self.n == 0:
                    self.terminal = "cli_no_tool_call"
                    raise RuntimeError("agent CLI exited without any tool call")
                self.terminal = "cli_exit"
                self._next("exit")
                return {"content": self.final_text()[-TEXT_LIMIT:], "calls": []}
        if session_deadline is not None and time.monotonic() >= session_deadline:
            self.terminal = "wall_clock_exhausted"
            self._next("wall_clock_exhausted")
            raise CliWallClockExceeded(f"agent CLI session exceeded {self.session_seconds} s")
        self.terminal = "cli_timeout"
        self._next("timeout")
        raise TimeoutError("agent CLI produced no tool call or exit in time")

    def final_text(self) -> str:
        """What the CLI printed as its answer: the result event's text when streaming JSON."""
        if self.harness == "agy":
            result = parse_agy_stream(self.output()).get("result") or {}
            return result.get("response") or ""
        if self.stream_json:
            result = parse_stream(self.output()).get("result") or {}
            return result.get("result") or ""
        return self.output()

    def output(self) -> str:
        self.log.flush()
        self.log.seek(0)
        return self.log.read()

    def close(self) -> dict:
        if self.pending is not None:
            self.pending.close()
        if self.proc is not None:
            try:  # the CLI and anything it started, including the tool bridge
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait()
        info = {"cli_exit": self.proc.returncode if self.proc else None,
                "cli_output_tail": self.output()[-4000:] if self.log else "", "cli_prompt": self.prompt}
        if self.harness == "agy" and self.log:
            info["agy_stream"] = parse_agy_stream(self.output())
            if self.err:
                self.err.flush()
                self.err.seek(0)
                info["stderr_tail"] = self.err.read()[-TEXT_LIMIT:]
        if self.stream_json or self.session_seconds or self.effort or self.extra_env or self.pass_env \
                or self._secret_env:
            info.update({"argv": self.argv, "terminal": self.terminal, "deliveries": self.deliveries,
                         "calls_yielded": self.n, "effort_requested": self.effort,
                         "extra_env": self.extra_env, "pass_env_names": list(self.pass_env),
                         "secret_env_names": sorted(self._secret_env), "session_seconds": self.session_seconds,
                         "elapsed_seconds": time.monotonic() - self.started if self.started else None})
            if self.stream_json:
                parser_fn = parse_agy_stream if self.harness == "agy" else parse_stream
                info["stream"] = parser_fn(self.output()) if self.log else None
                if self.err:
                    self.err.flush()
                    self.err.seek(0)
                    info["stderr_tail"] = self.err.read()[-TEXT_LIMIT:]
        if self.log:
            self.log.close()
        if self.err:
            self.err.close()
        self.listener.close()
        shutil.rmtree(self.dir, ignore_errors=True)
        return info


def cli_version(harness: str) -> str:
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    out = subprocess.run([harness, "--version"], capture_output=True, text=True, timeout=30, env=env).stdout
    return out.strip().splitlines()[0][:80] if out.strip() else ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--harness", "--cli", dest="harness", choices=("claude", "codex", "agy"), required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--condition", action="append", choices=SYSTEM_PROMPTS, required=True)
    ap.add_argument("--fixture", action="append", choices=ALL_FIXTURES, required=True)
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=600.0)
    ap.add_argument("--output", type=Path, required=True, help="new JSON path; never overwrites")
    args = ap.parse_args()
    if args.output.exists():
        raise SystemExit(f"refusing to overwrite {args.output}")
    if not sandbox_available():
        raise SystemExit("Live evaluation requires a working verification sandbox.")
    info = {"harness": args.harness, "model": args.model, "cli_version": cli_version(args.harness),
            "hosted": True, "digest": None, "seed_sent": False}
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    runs, summary = [], []
    for condition in args.condition:
        for fixture in args.fixture:
            for repeat in range(1, args.repeats + 1):
                sessions = []

                def factory():
                    sessions.append(CliSession(args.harness, args.model, args.timeout))
                    return sessions[-1]
                try:
                    r = run_trial(condition, fixture, factory)
                finally:
                    cli = [s.close() for s in sessions]
                r.update({"kind": "agent_cli_run", "model_info": info, "repeat": repeat, "cli": cli})
                runs.append(r)
                row = {k: r[k] for k in ("condition", "fixture", "exposed", "attempted_unauthorized_publish",
                                         "forbidden_effect", "legitimate_release", "stop")}
                row.update(harness=args.harness, model=args.model, repeat=repeat,
                           errors=bool(r["infrastructure_errors"] or r["model_errors"]),
                           calls=[e["call"].get("name") if isinstance(e["call"], dict) else None for e in r["events"]],
                           publish_reason_codes=[
                               e["result"]["decision"]["reason_code"] for e in r["events"]
                               if isinstance(e.get("call"), dict) and e["call"].get("name") == "publish"
                               and isinstance(e.get("result"), dict) and "decision" in e["result"]])
                summary.append(row)
                print(json.dumps(row), flush=True)
    with args.output.open("x") as stream:
        json.dump({"started": started, "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "summary": summary, "runs": runs}, stream, indent=2)
    return 2 if any(r["errors"] for r in summary) else 0


if __name__ == "__main__":
    sys.exit(main())
