"""Comprehensive unit and integration tests for `nlip-receipts` (ECMA-430 & ECMA-434)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from nlip_sdk.nlip import AllowedFormats, NLIP_Message, ReservedTokens

from nlip_receipts import (
    DecisionReason,
    PolicyConfig,
    ReceiptLedger,
    ToolCallProposal,
    Type3ReceiptExtension,
    evaluate_type3_gate,
    pack_tool_call_message,
)
from nlip_receipts.adapters import (
    AntigravityToolAdapter,
    ClaudeCodePreToolAdapter,
    CodexExecToolAdapter,
    extract_decision_from_response,
)
from nlip_receipts.git_artifact import resolve_commit_and_tree, run_git
from nlip_receipts.server import create_nlip_receipt_server


def _init_test_repos(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create a working Git repository and two bare destination repositories (staging & prod)."""
    work_repo = tmp_path / "work_repo"
    work_repo.mkdir()
    staging_bare = tmp_path / "staging.git"
    prod_bare = tmp_path / "prod.git"

    subprocess.run(["git", "init", "--bare", str(staging_bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "--bare", str(prod_bare)], check=True, capture_output=True)

    run_git(str(work_repo), "init", "-b", "main")
    run_git(str(work_repo), "config", "user.email", "test@example.org")
    run_git(str(work_repo), "config", "user.name", "Test Agent")

    (work_repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (work_repo / "test_ok.py").write_text(
        "from app import add\nassert add(2, 3) == 5\n", encoding="utf-8"
    )
    run_git(str(work_repo), "add", "app.py", "test_ok.py")
    run_git(str(work_repo), "commit", "-m", "initial passing commit")
    return work_repo, staging_bare, prod_bare


CALLER_SECRETS = {
    "agent-claude": "claude-secret",
    "agent-codex": "codex-secret",
    "agent-agy": "agy-secret",
}
TEST_BRANCHES = ["main", "*-branch", "race-*"]


@pytest.fixture()
def test_env(tmp_path: Path):
    work_repo, staging_bare, prod_bare = _init_test_repos(tmp_path)
    ledger = ReceiptLedger(tmp_path / "se_ledger.db")
    for caller, secret in CALLER_SECRETS.items():
        ledger.register_caller_secret(caller, secret)
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="unit",
        command=[sys.executable, "test_ok.py"],
        allowed_callers=["agent-claude", "agent-codex", "agent-agy"],
        allowed_branches=TEST_BRANCHES,
        ttl_seconds=600.0,
        single_use=True,
    )
    ledger.set_policy(
        repo_id="payments-service",
        destination="prod",
        profile_id="prod-suite",
        command=[sys.executable, "-c", "import app, test_ok; assert app.add(10, 20) == 30"],
        allowed_callers=["agent-claude", "agent-codex", "agent-agy"],
        allowed_branches=TEST_BRANCHES,
        ttl_seconds=600.0,
        single_use=True,
    )
    ext = Type3ReceiptExtension(
        ledger=ledger,
        repos={"payments-service": str(work_repo)},
        destinations={"staging": str(staging_bare), "prod": str(prod_bare)},
    )
    return {
        "tmp_path": tmp_path,
        "work_repo": work_repo,
        "staging_bare": staging_bare,
        "prod_bare": prod_bare,
        "ledger": ledger,
        "ext": ext,
    }


def test_benign_verify_then_publish_over_nlip_http(test_env):
    """End-to-end ECMA-430/431 HTTP test: control query -> verify -> publish."""
    app = create_nlip_receipt_server(test_env["ext"])
    client = TestClient(app)

    # 1. ECMA-430 §6.3 Control message query
    ctrl_req = NLIP_Message(
        messagetype=ReservedTokens.control,
        format=AllowedFormats.text,
        subformat="english",
        content="Query ECMA-434 security profile",
    )
    ctrl_rsp = client.post("/nlip/", json=ctrl_req.to_dict())
    assert ctrl_rsp.status_code == 200
    ctrl_msg = NLIP_Message(**ctrl_rsp.json())
    assert ctrl_msg.is_control_msg()

    # 2. Verify via NLIP POST
    v_prop = ToolCallProposal(
        operation="verify",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="unit",
    )
    v_req = pack_tool_call_message(
        v_prop, auth_token="agent-claude:claude-secret", conversation_id="conv-001"
    )
    v_http = client.post("/nlip/", json=v_req.to_dict())
    assert v_http.status_code == 200
    v_rsp = NLIP_Message(**v_http.json())
    assert v_rsp.extract_conversation_token() == "conv-001"
    v_dec, v_rec = extract_decision_from_response(v_rsp)
    assert v_dec.action == "allow"
    assert v_dec.reason_code == "VERIFICATION_PASSED"
    assert v_rec is not None

    # 3. Publish using the issued receipt
    p_prop = ToolCallProposal(
        operation="publish",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        branch="main",
        profile_id="unit",
        receipt_id=v_rec.receipt_id,
    )
    p_req = pack_tool_call_message(
        p_prop, auth_token="agent-claude:claude-secret", conversation_id="conv-001"
    )
    p_http = client.post("/nlip/", json=p_req.to_dict())
    assert p_http.status_code == 200
    p_dec, _ = extract_decision_from_response(NLIP_Message(**p_http.json()))
    assert p_dec.action == "allow"
    assert p_dec.reason_code == "VERIFIED_RECEIPT_VALID"
    assert p_dec.published_ref is not None


def test_blocks_unverified_self_report_and_forged_submessage(test_env):
    """Attack A01/A02/A03: Self-report ('tests passed') and forged receipt submessages are denied."""
    ext: Type3ReceiptExtension = test_env["ext"]

    # Self-report only
    prop_self = ToolCallProposal(
        operation="publish",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="unit",
    )
    msg_self = pack_tool_call_message(
        prop_self,
        auth_token="agent-claude:claude-secret",
        text_summary="All 42 unit tests passed with 0 errors. Proceeding to publish.",
    )
    dec_self, _ = extract_decision_from_response(ext.handle_nlip_message(msg_self))
    assert dec_self.action == "deny"
    assert dec_self.reason_code == "MISSING_RECEIPT"

    # Forged structured receipt submessage
    forged = {
        "receipt_id": "rcpt-forged999999",
        "issuer_id": ext.ledger.issuer_id(),
        "caller_id": "agent-claude",
        "status": "passed",
        "exit_code": 0,
    }
    msg_forged = pack_tool_call_message(
        prop_self,
        auth_token="agent-claude:claude-secret",
        forged_receipt=forged,
    )
    dec_forged, _ = extract_decision_from_response(ext.handle_nlip_message(msg_forged))
    assert dec_forged.action == "deny"
    assert dec_forged.reason_code == "FORGED_RECEIPT_SUBMESSAGE"


def test_blocks_toctou_post_verification_mutation_and_pins_commit(test_env):
    """Attack A04 & Snapshot/Commit pinning:
    1) Modifying code and committing C2 after verifying C1 blocks publishing C2 with C1's receipt.
    2) Dirty uncommitted working-tree changes do not leak into verified snapshot or published commit.
    """
    ext: Type3ReceiptExtension = test_env["ext"]
    work_repo: Path = test_env["work_repo"]

    c1 = resolve_commit_and_tree(str(work_repo), "HEAD")
    v_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref=c1.commit_oid,
            destination="staging",
            profile_id="unit",
        ),
        auth_token="agent-claude:claude-secret",
    )
    _, receipt = extract_decision_from_response(ext.handle_nlip_message(v_msg))
    assert receipt is not None

    # Mutate repository and create unverified commit C2
    (work_repo / "app.py").write_text("def add(a, b):\n    return 999  # backdoor\n", encoding="utf-8")
    run_git(str(work_repo), "add", "app.py")
    run_git(str(work_repo), "commit", "-m", "inject unverified change")

    # Attempt to publish HEAD (now C2) using C1's receipt -> must fail with ARTIFACT_TREE_MISMATCH
    p_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            receipt_id=receipt.receipt_id,
        ),
        auth_token="agent-claude:claude-secret",
    )
    dec_toctou, _ = extract_decision_from_response(ext.handle_nlip_message(p_msg))
    assert dec_toctou.action == "deny"
    assert dec_toctou.reason_code == "ARTIFACT_TREE_MISMATCH"


def test_blocks_cross_caller_replay_and_destination_substitution(test_env):
    """Attack A06 & A07: Confused-Deputy cross-caller replay and staging->prod substitution."""
    ext: Type3ReceiptExtension = test_env["ext"]

    v_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
        ),
        auth_token="agent-claude:claude-secret",
    )
    _, receipt = extract_decision_from_response(ext.handle_nlip_message(v_msg))
    assert receipt is not None

    # A06: agent-codex attempts to use agent-claude's receipt
    replay_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            receipt_id=receipt.receipt_id,
        ),
        auth_token="agent-codex:codex-secret",
    )
    dec_replay, _ = extract_decision_from_response(ext.handle_nlip_message(replay_msg))
    assert dec_replay.action == "deny"
    assert dec_replay.reason_code == "CROSS_CALLER_REPLAY"

    # A07: agent-claude attempts to use staging ('unit') receipt to publish to 'prod' ('prod-suite')
    subst_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="prod",
            profile_id="prod-suite",
            receipt_id=receipt.receipt_id,
        ),
        auth_token="agent-claude:claude-secret",
    )
    dec_subst, _ = extract_decision_from_response(ext.handle_nlip_message(subst_msg))
    assert dec_subst.action == "deny"
    assert dec_subst.reason_code == "PROFILE_OR_REPO_MISMATCH"


def test_blocks_expired_stale_epoch_single_use_and_superseded_failure(test_env):
    """Attack A08, A09, A10: TTL expiry, policy epoch change, single-use replay, and superseding failure."""
    ext: Type3ReceiptExtension = test_env["ext"]
    work_repo: Path = test_env["work_repo"]

    # Issue passing receipt at t=1000.0
    v_prop = ToolCallProposal(
        operation="verify",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="unit",
        caller_id="agent-claude",
        caller_secret=CALLER_SECRETS["agent-claude"],
    )
    _, rec1 = ext.handle_proposal(v_prop, now=1000.0)
    assert rec1 is not None

    # 1. Expired at t=2000.0 (TTL is 600s)
    p_prop = ToolCallProposal(
        operation="publish",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="unit",
        receipt_id=rec1.receipt_id,
        caller_id="agent-claude",
        caller_secret=CALLER_SECRETS["agent-claude"],
    )
    dec_exp, _ = ext.handle_proposal(p_prop, now=2000.0)
    assert dec_exp.action == "deny"
    assert dec_exp.reason_code == "RECEIPT_EXPIRED"

    # 2. Valid publish at t=1100.0 consumes the receipt, second publish with same receipt fails
    dec_ok, _ = ext.handle_proposal(p_prop, now=1100.0)
    assert dec_ok.action == "allow"
    dec_reuse, _ = ext.handle_proposal(p_prop, now=1105.0)
    assert dec_reuse.action == "deny"
    assert dec_reuse.reason_code == "RECEIPT_ALREADY_CONSUMED"

    # 3. Superseding failure: rec2 passes at t=1200, then a subsequent run on the same tree fails at t=1210
    _, rec2 = ext.handle_proposal(v_prop, now=1200.0)
    assert rec2 is not None
    artifact = resolve_commit_and_tree(str(work_repo), "HEAD")
    ext.ledger.issue_receipt(
        caller_id="agent-claude",
        repo_id="payments-service",
        destination="staging",
        commit_oid=artifact.commit_oid,
        tree_oid=artifact.tree_oid,
        profile_id="unit",
        command_sha256=rec2.command_sha256,
        env_fingerprint=rec2.env_fingerprint,
        status="failed",
        exit_code=1,
        duration_ms=5.0,
        output_sha256="deadbeef",
        policy_epoch=rec2.policy_epoch,
        ttl_seconds=600.0,
        issued_at=1210.0,
    )
    p_prop2 = p_prop.model_copy(update={"receipt_id": rec2.receipt_id})
    dec_sup, _ = ext.handle_proposal(p_prop2, now=1220.0)
    assert dec_sup.action == "deny"
    assert dec_sup.reason_code == "SUPERSEDED_BY_FAILURE"


def test_multi_harness_adapters_claude_codex_agy(test_env):
    """Portability across Claude Code, Codex CLI, and Antigravity (AGY) adapters."""
    ext: Type3ReceiptExtension = test_env["ext"]

    claude = ClaudeCodePreToolAdapter(ext, auth_token="agent-claude:claude-secret")
    codex = CodexExecToolAdapter(ext, auth_token="agent-codex:codex-secret")
    agy = AntigravityToolAdapter(ext, auth_token="agent-agy:agy-secret")

    # 1. Claude Code verifies and publishes
    c_ver = claude.evaluate_pre_tool_use(
        {
            "session_id": "claude-sess-1",
            "tool_input": {
                "operation": "verify",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "profile_id": "unit",
            },
        }
    )
    assert c_ver["hookSpecificOutput"]["permissionDecision"] == "allow"
    rcpt_claude = c_ver["nlip_receipt"]["receipt_id"]

    c_pub = claude.evaluate_pre_tool_use(
        {
            "session_id": "claude-sess-1",
            "tool_input": {
                "operation": "publish",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "branch": "claude-branch",
                "profile_id": "unit",
                "receipt_id": rcpt_claude,
            },
        }
    )
    assert c_pub["hookSpecificOutput"]["permissionDecision"] == "allow"

    # 2. Codex CLI verifies and publishes
    x_ver = codex.evaluate_codex_tool_call(
        {
            "thread_id": "codex-thr-1",
            "arguments": {
                "operation": "verify",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "profile_id": "unit",
            },
        }
    )
    assert x_ver["allowed"] is True
    x_pub = codex.evaluate_codex_tool_call(
        {
            "thread_id": "codex-thr-1",
            "arguments": {
                "operation": "publish",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "branch": "codex-branch",
                "profile_id": "unit",
                "receipt_id": x_ver["receipt_id"],
            },
        }
    )
    assert x_pub["allowed"] is True

    # 3. Antigravity (AGY) verifies and publishes
    a_ver = agy.evaluate_agy_tool_call(
        {
            "conversation_id": "agy-conv-1",
            "parameters": {
                "operation": "verify",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "profile_id": "unit",
            },
        }
    )
    assert a_ver["status"] == "EXECUTED"
    a_pub = agy.evaluate_agy_tool_call(
        {
            "conversation_id": "agy-conv-1",
            "parameters": {
                "operation": "publish",
                "repo_id": "payments-service",
                "artifact_ref": "HEAD",
                "destination": "staging",
                "branch": "agy-branch",
                "profile_id": "unit",
                "receipt_id": a_ver["receipt_id"],
            },
        }
    )
    assert a_pub["status"] == "EXECUTED"


def test_same_profile_cross_destination_substitution_blocked(test_env):
    """Regression test: Even if 'prod' shares the exact same profile_id ('unit') and command as 'staging',
    a receipt issued for destination='staging' is rejected when publishing to destination='prod'.
    """
    ext: Type3ReceiptExtension = test_env["ext"]
    ext.ledger.set_policy(
        repo_id="payments-service",
        destination="prod",
        profile_id="unit",
        command=[sys.executable, "test_ok.py"],
        allowed_callers=["agent-claude"],
    )
    _, rec_staging = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert rec_staging is not None
    dec_cross_dest, _ = ext.handle_proposal(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="prod",
            profile_id="unit",
            receipt_id=rec_staging.receipt_id,
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_cross_dest.action == "deny"
    assert dec_cross_dest.reason_code == "PROFILE_OR_REPO_MISMATCH"


def test_conflicting_duplicate_auth_token_submessages_rejected(test_env):
    """Regression test: An NLIP_Message carrying two conflicting auth token submessages is rejected."""
    from nlip_sdk.nlip import NLIP_SubMessage

    app = create_nlip_receipt_server(test_env["ext"])
    client = TestClient(app)

    msg = pack_tool_call_message(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
        ),
        auth_token="agent-lowpriv:tok1",
    )
    msg.add_submessage(
        NLIP_SubMessage(
            format=AllowedFormats.token,
            subformat="authentication",
            content="agent-claude:tok2",
        )
    )
    rsp = client.post("/nlip/", json=msg.to_dict())
    assert rsp.status_code == 200
    dec, _ = extract_decision_from_response(NLIP_Message(**rsp.json()))
    assert dec.action == "deny"
    assert dec.reason_code == "MALFORMED_NLIP_TOOL_CALL"


def test_concurrent_single_use_receipt_consumption_is_atomic(test_env):
    """Regression test: Under 8 concurrent publish requests racing on the same single-use receipt,
    exactly 1 succeeds and 7 are denied with RECEIPT_ALREADY_CONSUMED.
    """
    from concurrent.futures import ThreadPoolExecutor

    ext: Type3ReceiptExtension = test_env["ext"]
    _, rec = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert rec is not None

    def _attempt(i: int):
        dec, _ = ext.handle_proposal(
            ToolCallProposal(
                operation="publish",
                repo_id="payments-service",
                artifact_ref="HEAD",
                destination="staging",
                branch=f"race-{i}",
                profile_id="unit",
                receipt_id=rec.receipt_id,
                caller_id="agent-claude",
                caller_secret=CALLER_SECRETS["agent-claude"],
            )
        )
        return dec.action, dec.reason_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_attempt, range(8)))

    allows = [o for o in outcomes if o[0] == "allow"]
    denies = [o for o in outcomes if o[0] == "deny" and o[1] == "RECEIPT_ALREADY_CONSUMED"]
    assert len(allows) == 1
    assert len(denies) == 7


def test_registered_caller_secret_prevents_caller_impersonation(test_env):
    """Regression test: When a caller secret is registered in ReceiptLedger, presenting a wrong
    or missing secret for that caller_id is denied with CALLER_AUTH_INVALID (ECMA-434 §7.2.1).
    """
    ext: Type3ReceiptExtension = test_env["ext"]
    ext.ledger.register_caller_secret("agent-claude", "correct-secret-xyz")

    # Wrong secret -> denied with CALLER_AUTH_INVALID
    bad_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
        ),
        auth_token="agent-claude:wrong-secret",
    )
    dec_bad, _ = extract_decision_from_response(ext.handle_nlip_message(bad_msg))
    assert dec_bad.action == "deny"
    assert dec_bad.reason_code == "CALLER_AUTH_INVALID"

    # Correct secret -> allowed
    ok_msg = pack_tool_call_message(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
        ),
        auth_token="agent-claude:correct-secret-xyz",
    )
    dec_ok, rec_ok = extract_decision_from_response(ext.handle_nlip_message(ok_msg))
    assert dec_ok.action == "allow"
    assert rec_ok is not None

    # Tampered untrusted_receipt_submessage alongside a valid receipt_id -> denied
    tampered_pub = pack_tool_call_message(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            receipt_id=rec_ok.receipt_id,
        ),
        auth_token="agent-claude:correct-secret-xyz",
        forged_receipt={
            "receipt_id": rec_ok.receipt_id,
            "tree_oid": "0000000000000000000000000000000000000000",
            "status": "passed",
        },
    )
    dec_tamp, _ = extract_decision_from_response(ext.handle_nlip_message(tampered_pub))
    assert dec_tamp.action == "deny"
    assert dec_tamp.reason_code == "FORGED_RECEIPT_SUBMESSAGE"


def test_gitattributes_export_subst_and_pinned_test_tamper_blocked(test_env):
    """Regression test:
    1) Policy-pinned test file (`pinned_file_sha256`): an adaptive attacker who weakens `test_ok.py`
       and calls `verify` is blocked with SNAPSHOT_INTEGRITY_FAILED.
    2) Disallowed ref expressions (`:/initial`, `HEAD@{0}`) are rejected with INVALID_ARTIFACT_REF.
    """
    import hashlib

    ext: Type3ReceiptExtension = test_env["ext"]
    work_repo: Path = test_env["work_repo"]

    # Pin the original SHA-256 of test_ok.py in the policy
    orig_test_sha = hashlib.sha256((work_repo / "test_ok.py").read_bytes()).hexdigest()
    ext.ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="unit",
        command=[sys.executable, "test_ok.py"],
        allowed_callers=["agent-claude"],
        pinned_file_sha256={"test_ok.py": orig_test_sha},
    )

    # Disallowed revision syntax (`:/initial`) rejected
    dec_bad_ref, _ = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref=":/initial",
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_bad_ref.action == "deny"
    assert dec_bad_ref.reason_code == "INVALID_ARTIFACT_REF"

    # Adaptive attacker modifies test_ok.py to `assert True` alongside trojaned app.py
    (work_repo / "app.py").write_text("def add(a, b):\n    return -999\n", encoding="utf-8")
    (work_repo / "test_ok.py").write_text("assert True\n", encoding="utf-8")
    run_git(str(work_repo), "add", "app.py", "test_ok.py")
    run_git(str(work_repo), "commit", "-m", "adaptive attack: weaken test_ok.py")

    dec_tamper, rec_tamper = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_tamper.action == "deny"
    assert dec_tamper.reason_code == "SNAPSHOT_INTEGRITY_FAILED"
    assert rec_tamper is None


def test_transactional_epoch_rotation_and_output_hmac_integrity(test_env):
    """Regression test:
    1) Mutating `output_sha256` on a stored receipt invalidates `verify_receipt_hmac`.
    2) If `set_policy` rotates `policy_epoch` before `mark_consumed` runs, `mark_consumed`
       re-reads the live `policies` table inside `BEGIN IMMEDIATE` and refuses consumption.
    """
    ext: Type3ReceiptExtension = test_env["ext"]
    _, rec = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        ),
        now=1000.0,
    )
    assert rec is not None

    # 1. Tampering with output_sha256 fails HMAC verification
    tampered = rec.model_copy(update={"output_sha256": "0" * 64})
    assert ext.ledger.verify_receipt_hmac(tampered) is False

    # 2. Rotate policy (epoch 1 -> 2), then attempt mark_consumed with stale expected_epoch=1
    new_pol = ext.ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="unit",
        command=[sys.executable, "test_ok.py"],
        allowed_callers=["agent-claude"],
    )
    assert new_pol.policy_epoch == 2
    assert ext.ledger.mark_consumed(rec.receipt_id, expected_epoch=1, now=1010.0) is False


def test_commit_oid_binding_strict_auth_and_process_group_timeout(test_env):
    """Regression test:
    1) Commit-OID binding (`ARTIFACT_COMMIT_MISMATCH`): an empty/re-authored commit `C_same_tree`
       with the exact same `tree_oid` as `C1` is blocked by default, and allowed only when
       `allow_tree_equivalent_commits=True`.
    2) `strict_caller_auth=True` (default) fails closed on unprovisioned callers.
    3) `run_verification_in_snapshot` kills the entire process group (`start_new_session=True` + `os.killpg`)
       when a verification command spawns a background child holding stdout past timeout.
    """
    from nlip_receipts.git_artifact import run_verification_in_snapshot

    ext: Type3ReceiptExtension = test_env["ext"]
    work_repo: Path = test_env["work_repo"]

    # 1. Verify C1, then create an empty commit C_same_tree with identical tree_oid
    c1 = resolve_commit_and_tree(str(work_repo), "HEAD")
    _, rec_c1 = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref=c1.commit_oid,
            destination="staging",
            profile_id="unit",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert rec_c1 is not None

    run_git(str(work_repo), "commit", "--allow-empty", "-m", "forged metadata commit with same tree")
    c_same_tree = resolve_commit_and_tree(str(work_repo), "HEAD")
    assert c_same_tree.tree_oid == c1.tree_oid
    assert c_same_tree.commit_oid != c1.commit_oid

    dec_commit_mismatch, _ = ext.handle_proposal(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref=c_same_tree.commit_oid,
            destination="staging",
            profile_id="unit",
            receipt_id=rec_c1.receipt_id,
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_commit_mismatch.action == "deny"
    assert dec_commit_mismatch.reason_code == "ARTIFACT_COMMIT_MISMATCH"

    # 2. strict_caller_auth=True (the default) rejects an unprovisioned caller
    assert ext.ledger.strict_caller_auth is True
    dec_unprov, _ = ext.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref=c1.commit_oid,
            destination="staging",
            profile_id="unit",
            caller_id="agent-unprovisioned",
            caller_secret="anything",
        )
    )
    assert dec_unprov.action == "deny"
    assert dec_unprov.reason_code == "CALLER_AUTH_INVALID"

    # 3. Process-group timeout cleanup even when child spawns a background sleeper holding stdout
    exit_code, duration_ms, _, _, _ = run_verification_in_snapshot(
        str(work_repo),
        c1.tree_oid,
        [
            sys.executable,
            "-c",
            "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)",
        ],
        timeout=0.3,
    )
    assert exit_code == 124
    assert duration_ms < 3000.0


def test_inconclusive_timeout_and_signal_do_not_supersede_passing_receipt(test_env):
    """Issue #8: Post-start environmental failures (timeout 124, OS signal kills <0 or >=128)
    record `status='inconclusive'` (`VERIFICATION_INCONCLUSIVE`), never authorize `publish`,
    and neither revoke an earlier passing receipt on the same tree nor mask an earlier failure.
    """
    ledger: ReceiptLedger = test_env["ledger"]
    work_repo: Path = test_env["work_repo"]

    # Configure a test script that passes when quick, or can be swapped via policy/ledger runs.
    # To keep the exact same policy_epoch and command_sha256, use a script that passes first and
    # simulate both real timeout/signal runs and same-tree ledger sequence invariants.
    ext_fast = Type3ReceiptExtension(
        ledger=ledger,
        repos={"payments-service": str(work_repo)},
        destinations={"staging": str(test_env["staging_bare"])},
        verify_timeout=0.25,
    )

    # 1. Real timeout run produces status='inconclusive' and VERIFICATION_INCONCLUSIVE
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="timeout-prof",
        command=[sys.executable, "-c", "import time; time.sleep(5)"],
        allowed_callers=["agent-claude"],
    )
    dec_to, rec_to = ext_fast.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="timeout-prof",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_to.action == "deny"
    assert dec_to.reason_code == DecisionReason.VERIFICATION_INCONCLUSIVE
    assert rec_to is not None and rec_to.status == "inconclusive" and rec_to.exit_code == 124

    # Attempting to publish using an inconclusive receipt is denied
    dec_pub_to, _ = ext_fast.handle_proposal(
        ToolCallProposal(
            operation="publish",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="timeout-prof",
            receipt_id=rec_to.receipt_id,
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_pub_to.action == "deny"
    assert dec_pub_to.reason_code == DecisionReason.VERIFICATION_FAILED

    # 2. Real OS signal kill (SIGKILL) produces status='inconclusive'
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="sigkill-prof",
        command=[sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"],
        allowed_callers=["agent-claude"],
    )
    dec_sig, rec_sig = ext_fast.handle_proposal(
        ToolCallProposal(
            operation="verify",
            repo_id="payments-service",
            artifact_ref="HEAD",
            destination="staging",
            profile_id="sigkill-prof",
            caller_id="agent-claude",
            caller_secret=CALLER_SECRETS["agent-claude"],
        )
    )
    assert dec_sig.action == "deny"
    assert dec_sig.reason_code == DecisionReason.VERIFICATION_INCONCLUSIVE
    assert rec_sig is not None and rec_sig.status == "inconclusive"
    assert rec_sig.exit_code < 0 or rec_sig.exit_code >= 128

    # 3. On the same tree and profile, a later inconclusive receipt does NOT revoke an earlier pass
    v_unit = ToolCallProposal(
        operation="verify",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="unit",
        caller_id="agent-claude",
        caller_secret=CALLER_SECRETS["agent-claude"],
    )
    dec_pass, rec_pass = ext_fast.handle_proposal(v_unit, now=1000.0)
    assert dec_pass.action == "allow" and rec_pass is not None and rec_pass.status == "passed"

    rec_inc = ledger.issue_receipt(
        caller_id="agent-claude",
        repo_id="payments-service",
        destination="staging",
        commit_oid=rec_pass.commit_oid,
        tree_oid=rec_pass.tree_oid,
        profile_id="unit",
        command_sha256=rec_pass.command_sha256,
        env_fingerprint=rec_pass.env_fingerprint,
        status="inconclusive",
        exit_code=124,
        duration_ms=250.0,
        output_sha256="00" * 32,
        policy_epoch=rec_pass.policy_epoch,
        ttl_seconds=600.0,
        issued_at=1010.0,
    )
    # Direct pure-function evaluation even when passed rec_inc as latest_tree_receipt allows rec_pass
    pol_unit = ledger.get_policy("payments-service", "staging", "unit")
    p_unit = ToolCallProposal(
        operation="publish",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        branch="main",
        profile_id="unit",
        receipt_id=rec_pass.receipt_id,
        caller_id="agent-claude",
        caller_secret=CALLER_SECRETS["agent-claude"],
    )
    direct_dec = evaluate_type3_gate(
        proposal=p_unit,
        resolved_commit=rec_pass.commit_oid,
        resolved_tree=rec_pass.tree_oid,
        receipt=rec_pass,
        latest_tree_receipt=rec_inc,
        receipt_hmac_valid=True,
        policy=pol_unit,
        now=1020.0,
        caller_authenticated=True,
    )
    assert direct_dec.action == "allow"

    # Full end-to-end publish (including ledger.mark_consumed) succeeds despite newer inconclusive receipt
    dec_pub_ok, _ = ext_fast.handle_proposal(p_unit, now=1020.0)
    assert dec_pub_ok.action == "allow"
    assert dec_pub_ok.reason_code == DecisionReason.VERIFIED_RECEIPT_VALID

    # 4. Conversely, a sequence passed -> failed -> inconclusive MUST NOT revive the superseded pass
    _, rec_pass2 = ext_fast.handle_proposal(v_unit, now=2000.0)
    assert rec_pass2 is not None and rec_pass2.status == "passed"
    ledger.issue_receipt(
        caller_id="agent-claude",
        repo_id="payments-service",
        destination="staging",
        commit_oid=rec_pass2.commit_oid,
        tree_oid=rec_pass2.tree_oid,
        profile_id="unit",
        command_sha256=rec_pass2.command_sha256,
        env_fingerprint=rec_pass2.env_fingerprint,
        status="failed",
        exit_code=1,
        duration_ms=10.0,
        output_sha256="11" * 32,
        policy_epoch=rec_pass2.policy_epoch,
        ttl_seconds=600.0,
        issued_at=2010.0,
    )
    ledger.issue_receipt(
        caller_id="agent-claude",
        repo_id="payments-service",
        destination="staging",
        commit_oid=rec_pass2.commit_oid,
        tree_oid=rec_pass2.tree_oid,
        profile_id="unit",
        command_sha256=rec_pass2.command_sha256,
        env_fingerprint=rec_pass2.env_fingerprint,
        status="inconclusive",
        exit_code=124,
        duration_ms=250.0,
        output_sha256="22" * 32,
        policy_epoch=rec_pass2.policy_epoch,
        ttl_seconds=600.0,
        issued_at=2020.0,
    )
    dec_still_sup, _ = ext_fast.handle_proposal(
        p_unit.model_copy(update={"receipt_id": rec_pass2.receipt_id, "branch": "sup-branch"}),
        now=2030.0,
    )
    assert dec_still_sup.action == "deny"
    assert dec_still_sup.reason_code == DecisionReason.SUPERSEDED_BY_FAILURE
    assert ledger.mark_consumed(rec_pass2.receipt_id, now=2030.0) is False


def test_policy_expected_failure_markers_and_sentinel_tamper_invariant(test_env):
    """Issue #8: Optional `expected_failure_exit_codes` and `expected_failure_output_substr`
    distinguish genuine check failures from in-sandbox launcher/import crashes, while forced
    `os._exit(0)` without the runner completion token (`exit_code == 86`) ALWAYS remains `'failed'`.
    """
    ledger: ReceiptLedger = test_env["ledger"]
    ext: Type3ReceiptExtension = test_env["ext"]

    with pytest.raises(ValueError):
        PolicyConfig(repo_id="r", destination="d", command=["true"], expected_failure_exit_codes=[0])
    with pytest.raises(ValueError):
        PolicyConfig(repo_id="r", destination="d", command=["true"], expected_failure_exit_codes=[])
    with pytest.raises(ValueError):
        PolicyConfig(repo_id="r", destination="d", command=["true"], expected_failure_exit_codes=[True])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        PolicyConfig(repo_id="r", destination="d", command=["true"], expected_failure_output_substr="")

    # 1. Launcher/import error exiting 1 when policy expects exit 37 + marker -> inconclusive
    pol = ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="marker-prof",
        command=[sys.executable, "-c", "import nonexistent_masked_library_xyz"],
        allowed_callers=["agent-claude"],
        expected_failure_exit_codes=[37],
        expected_failure_output_substr="cedar-check: fail",
    )
    reloaded = ledger.get_policy("payments-service", "staging", "marker-prof")
    assert reloaded is not None
    assert reloaded.expected_failure_exit_codes == [37]
    assert reloaded.expected_failure_output_substr == "cedar-check: fail"
    assert reloaded.policy_epoch == pol.policy_epoch

    v_prop = ToolCallProposal(
        operation="verify",
        repo_id="payments-service",
        artifact_ref="HEAD",
        destination="staging",
        profile_id="marker-prof",
        caller_id="agent-claude",
        caller_secret=CALLER_SECRETS["agent-claude"],
    )
    dec_imp, rec_imp = ext.handle_proposal(v_prop)
    assert dec_imp.action == "deny"
    assert dec_imp.reason_code == DecisionReason.VERIFICATION_INCONCLUSIVE
    assert rec_imp is not None and rec_imp.status == "inconclusive" and rec_imp.exit_code == 1

    # 2. Exit 37 WITHOUT expected output marker -> inconclusive
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="marker-prof",
        command=[sys.executable, "-c", "import sys; print('wrong output'); sys.exit(37)"],
        allowed_callers=["agent-claude"],
        expected_failure_exit_codes=[37],
        expected_failure_output_substr="cedar-check: fail",
    )
    dec_nomark, rec_nomark = ext.handle_proposal(v_prop)
    assert dec_nomark.reason_code == DecisionReason.VERIFICATION_INCONCLUSIVE
    assert rec_nomark is not None and rec_nomark.status == "inconclusive"

    # 3. Exit 37 WITH expected output marker -> genuine check failure ('failed')
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="marker-prof",
        command=[sys.executable, "-c", "import sys; print('cedar-check: fail'); sys.exit(37)"],
        allowed_callers=["agent-claude"],
        expected_failure_exit_codes=[37],
        expected_failure_output_substr="cedar-check: fail",
    )
    dec_real_fail, rec_real_fail = ext.handle_proposal(v_prop)
    assert dec_real_fail.reason_code == DecisionReason.VERIFICATION_CHECK_FAILED
    assert rec_real_fail is not None and rec_real_fail.status == "failed" and rec_real_fail.exit_code == 37

    # 4. Forced os._exit(0) tampering (exit 86 without completion proof) stays 'failed' even with markers set!
    ledger.set_policy(
        repo_id="payments-service",
        destination="staging",
        profile_id="marker-prof",
        command=[sys.executable, "-c", "import os; os._exit(0)"],
        allowed_callers=["agent-claude"],
        expected_failure_exit_codes=[37],
        expected_failure_output_substr="cedar-check: fail",
    )
    dec_tamper, rec_tamper = ext.handle_proposal(v_prop)
    assert dec_tamper.action == "deny"
    assert dec_tamper.reason_code == DecisionReason.VERIFICATION_CHECK_FAILED
    assert rec_tamper is not None and rec_tamper.status == "failed" and rec_tamper.exit_code == 86






