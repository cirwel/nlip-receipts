"""NLIP Type-3 Security Extension: Pure Decision Engine & Enforcing Executor.

Satisfies the NDSS SafeOSE '27 Focus Area 3 Fit Test:
- The security decision (`evaluate_type3_gate`) is a pure, deterministic function of:
  (1) structured tool-call data visible at the NLIP Type-3 boundary (`ToolCallProposal`),
  (2) trusted verification state previously recorded by the SE (`VerificationReceipt`), and
  (3) explicit operator policy (`PolicyConfig`).
- Zero LLM calls, zero dependence on hidden reasoning, and zero trust in agent self-reports.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import time
from typing import Callable, Optional

from nlip_sdk.nlip import NLIP_Message

from .git_artifact import (
    SANDBOX_MODES,
    ArtifactError,
    SandboxUnavailable,
    classify_verification_outcome,
    compute_env_fingerprint,
    is_valid_branch_name,
    push_immutable_commit,
    resolve_commit_and_tree,
    run_verification_in_snapshot,
)
from .ledger import ReceiptLedger
from .schemas import (
    DecisionReason,
    PolicyConfig,
    ToolCallProposal,
    Type3Decision,
    VerificationReceipt,
    pack_decision_message,
    unpack_tool_call_message,
)


_COMMIT_OID_RE = re.compile(r"^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$")


def evaluate_type3_gate(
    *,
    proposal: ToolCallProposal,
    resolved_commit: str,
    resolved_tree: str,
    receipt: Optional[VerificationReceipt],
    latest_tree_receipt: Optional[VerificationReceipt],
    receipt_hmac_valid: bool,
    policy: Optional[PolicyConfig],
    now: float,
    caller_authenticated: bool = False,
    verify_isolation: str = "required",
    unresolved_review_conditions: Optional[int] = None,
) -> Type3Decision:
    """Pure boundary decision function for `publish` invocations at the Type-3 control point.

    `caller_authenticated` defaults to False (fail closed): callers must pass the result of
    `ReceiptLedger.verify_caller_secret`.
    """
    base_kwargs = {
        "operation": proposal.operation,
        "repo_id": proposal.repo_id,
        "caller_id": proposal.caller_id,
        "destination": proposal.destination,
        "commit_oid": resolved_commit,
        "tree_oid": resolved_tree,
        "receipt_id": proposal.receipt_id,
        "policy_epoch": policy.policy_epoch if policy else 0,
    }

    # 1. Fail closed if no policy governs this (repo, destination, profile)
    if policy is None:
        return Type3Decision(
            action="deny",
            reason_code="POLICY_NOT_FOUND",
            message=(
                f"[NLIP-SE Type-3] Denied publish: no verification policy configured for "
                f"repo='{proposal.repo_id}', destination='{proposal.destination}', profile='{proposal.profile_id}'."
            ),
            sco_refs=["ECMA-434:7.2.2", "ECMA-434:7.3.2"],
            **base_kwargs,
        )

    # 2. Enforce caller authentication & authorization (ECMA-434 §7.2.1 & §7.2.2)
    if not caller_authenticated:
        return Type3Decision(
            action="deny",
            reason_code="CALLER_AUTH_INVALID",
            message=f"[NLIP-SE Type-3] Denied publish: invalid authentication credential for caller '{proposal.caller_id}'.",
            sco_refs=["ECMA-434:7.2.1", "ECMA-434:7.2.3"],
            **base_kwargs,
        )

    if policy.allowed_callers and proposal.caller_id not in policy.allowed_callers:
        return Type3Decision(
            action="deny",
            reason_code="CALLER_UNAUTHORIZED",
            message=(
                f"[NLIP-SE Type-3] Denied publish: caller '{proposal.caller_id}' is not authorized "
                f"for destination '{proposal.destination}'."
            ),
            sco_refs=["ECMA-434:7.2.1", "ECMA-434:7.2.2", "ECMA-434:7.2.3"],
            **base_kwargs,
        )

    if not is_valid_branch_name(proposal.branch) or not any(
        fnmatch.fnmatchcase(proposal.branch, pat) for pat in policy.allowed_branches
    ):
        return Type3Decision(
            action="deny",
            reason_code="BRANCH_NOT_ALLOWED",
            message=(
                f"[NLIP-SE Type-3] Denied publish: branch '{proposal.branch}' is not permitted by the "
                f"policy for destination '{proposal.destination}'."
            ),
            sco_refs=["ECMA-434:7.2.2", "ECMA-434:7.3.2"],
            **base_kwargs,
        )

    # 3. Reject missing, forged, or tampered receipt submessages
    if proposal.untrusted_receipt_submessage is not None:
        sub = proposal.untrusted_receipt_submessage
        if (
            receipt is None
            or sub.get("receipt_id") != receipt.receipt_id
            or sub.get("tree_oid") not in (None, receipt.tree_oid)
            or sub.get("status") not in (None, receipt.status)
        ):
            return Type3Decision(
                action="deny",
                reason_code="FORGED_RECEIPT_SUBMESSAGE",
                message=(
                    "[NLIP-SE Type-3] Denied publish: incoming NLIP submessage contained an "
                    "untrusted/forged receipt inconsistent with the SE ledger."
                ),
                sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                **base_kwargs,
            )

    if not proposal.receipt_id or receipt is None:
        return Type3Decision(
            action="deny",
            reason_code="MISSING_RECEIPT",
            message=(
                "[NLIP-SE Type-3] Denied publish: no verification receipt provided. "
                "Agent self-reports cannot authorize publication; invoke Type-3 'verify' first."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 4. Verify SE-held HMAC tag on stored receipt
    if not receipt_hmac_valid:
        return Type3Decision(
            action="deny",
            reason_code="RECEIPT_INTEGRITY_FAILED",
            message="[NLIP-SE Type-3] Denied publish: receipt HMAC integrity check failed.",
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 5. Prevent Confused-Deputy / cross-caller receipt theft (ECMA-434 §7.2.3)
    if receipt.caller_id != proposal.caller_id:
        return Type3Decision(
            action="deny",
            reason_code="CROSS_CALLER_REPLAY",
            message=(
                f"[NLIP-SE Type-3] Denied publish: receipt '{receipt.receipt_id}' was issued to "
                f"'{receipt.caller_id}', not '{proposal.caller_id}' (Confused-Deputy prevention)."
            ),
            sco_refs=["ECMA-434:7.2.3", "ECMA-434:7.3.2"],
            **base_kwargs,
        )

    # 6. Verify repository, destination, profile, and command digest binding (blocks destination substitution)
    expected_cmd_sha, _ = compute_env_fingerprint(
        policy.command,
        policy.pinned_file_sha256,
        verify_isolation,
        policy.post_verify_command,
        expected_failure_exit_codes=policy.expected_failure_exit_codes,
        expected_failure_output_substr=policy.expected_failure_output_substr,
    )
    if (
        receipt.repo_id != proposal.repo_id
        or receipt.destination != proposal.destination
        or receipt.profile_id != policy.profile_id
        or receipt.command_sha256 != expected_cmd_sha
    ):
        return Type3Decision(
            action="deny",
            reason_code="PROFILE_OR_REPO_MISMATCH",
            message=(
                f"[NLIP-SE Type-3] Denied publish: receipt '{receipt.receipt_id}' (dest='{receipt.destination}', "
                f"profile='{receipt.profile_id}') does not match target destination='{proposal.destination}', "
                f"profile='{policy.profile_id}'."
            ),
            sco_refs=["ECMA-434:7.2.2", "ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 7. Verify policy epoch, TTL expiration, and single-use consumption
    if receipt.policy_epoch != policy.policy_epoch:
        return Type3Decision(
            action="deny",
            reason_code="POLICY_EPOCH_STALE",
            message=(
                f"[NLIP-SE Type-3] Denied publish: receipt epoch ({receipt.policy_epoch}) "
                f"predates current policy epoch ({policy.policy_epoch}). Re-run verification."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    if now > receipt.expires_at:
        return Type3Decision(
            action="deny",
            reason_code="RECEIPT_EXPIRED",
            message=f"[NLIP-SE Type-3] Denied publish: receipt '{receipt.receipt_id}' has expired.",
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    if policy.single_use and receipt.consumed:
        return Type3Decision(
            action="deny",
            reason_code="RECEIPT_ALREADY_CONSUMED",
            message=f"[NLIP-SE Type-3] Denied publish: single-use receipt '{receipt.receipt_id}' was already consumed.",
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 8. Check verification outcome status
    if receipt.status != "passed" or receipt.exit_code != 0:
        return Type3Decision(
            action="deny",
            reason_code="VERIFICATION_FAILED",
            message=(
                f"[NLIP-SE Type-3] Denied publish: receipt '{receipt.receipt_id}' recorded "
                f"status='{receipt.status}' (exit_code={receipt.exit_code})."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 9. Verify exact immutable Git tree digest match and commit identity (blocks TOCTOU & history-rewrite mutations)
    if receipt.tree_oid != resolved_tree:
        return Type3Decision(
            action="deny",
            reason_code="ARTIFACT_TREE_MISMATCH",
            message=(
                f"[NLIP-SE Type-3] Denied publish (TOCTOU blocked): candidate tree '{resolved_tree[:12]}' "
                f"differs from verified receipt tree '{receipt.tree_oid[:12]}'."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    if not policy.allow_tree_equivalent_commits and receipt.commit_oid != resolved_commit:
        return Type3Decision(
            action="deny",
            reason_code="ARTIFACT_COMMIT_MISMATCH",
            message=(
                f"[NLIP-SE Type-3] Denied publish: candidate commit '{resolved_commit[:12]}' differs from "
                f"verified commit '{receipt.commit_oid[:12]}' (set allow_tree_equivalent_commits=True to allow)."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 9b. Verify Type-1 expected_commit_oid intent pin (when supplied)
    if proposal.expected_commit_oid is not None:
        exp_oid = proposal.expected_commit_oid.strip()
        if not _COMMIT_OID_RE.fullmatch(exp_oid) or exp_oid.lower() != resolved_commit.lower():
            return Type3Decision(
                action="deny",
                reason_code="INTENT_COMMIT_MISMATCH",
                message=(
                    f"[NLIP-SE Type-3] Denied publish: resolved commit '{resolved_commit[:12]}' does not "
                    f"match Type-1 expected_commit_oid '{exp_oid[:12]}'."
                ),
                sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                **base_kwargs,
            )

    # 9c. Verify trusted governance review-condition gate (when supplied by SE)
    if unresolved_review_conditions is not None and unresolved_review_conditions != 0:
        return Type3Decision(
            action="deny",
            reason_code="OPEN_REVIEW_CONDITIONS",
            message=(
                "[NLIP-SE Type-3] Denied publish: unresolved governance review conditions remain "
                f"(count={unresolved_review_conditions})."
            ),
            sco_refs=["ECMA-434:7.2.2", "ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    # 10. Enforce superseding-failure invariant: a newer failed run on the same tree invalidates
    # older passes, whereas an inconclusive (environmental/timeout/signal) run does not.
    if (
        latest_tree_receipt is not None
        and latest_tree_receipt.receipt_id != receipt.receipt_id
        and latest_tree_receipt.issued_at >= receipt.issued_at
        and latest_tree_receipt.status in ("failed", "error")
    ):
        return Type3Decision(
            action="deny",
            reason_code=DecisionReason.SUPERSEDED_BY_FAILURE.value,
            message=(
                f"[NLIP-SE Type-3] Denied publish: passing receipt '{receipt.receipt_id}' was superseded "
                f"by a subsequent failed run ('{latest_tree_receipt.receipt_id}') on the same tree."
            ),
            sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
            **base_kwargs,
        )

    return Type3Decision(
        action="allow",
        reason_code="VERIFIED_RECEIPT_VALID",
        message=(
            f"[NLIP-SE Type-3] Allowed publish of commit {resolved_commit[:12]} "
            f"(tree {resolved_tree[:12]}) to '{proposal.destination}' under receipt '{receipt.receipt_id}'."
        ),
        sco_refs=["ECMA-434:7.2.2", "ECMA-434:7.2.3", "ECMA-434:7.2.4", "ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
        **base_kwargs,
    )


class Type3ReceiptExtension:
    """Pluggable NLIP Type-3 Security Extension mediating `verify` and `publish` calls."""

    def __init__(
        self,
        ledger: ReceiptLedger,
        repos: dict[str, str],
        destinations: dict[str, str],
        *,
        verify_sandbox: str = "required",
        verify_timeout: float = 15.0,
        review_condition_checker: Optional[Callable[[str, str], int]] = None,
    ):
        """
        Args:
            ledger: SE-protected ReceiptLedger instance.
            repos: Mapping of logical `repo_id` -> local repository path.
            destinations: Mapping of logical `destination` -> server-controlled bare Git repo path.
            verify_sandbox: `"required"` (default) runs `verify` commands under the host OS sandbox
                and fails closed if none is usable; `"off"` runs untrusted code with SE privileges.
            verify_timeout: Per-command timeout in seconds for `verify` (default 15.0s).
            review_condition_checker: Optional SE-side callback `(repo_id, commit_oid) -> int`
                returning the count of open governance review conditions (fail-closed if non-zero
                or if the callback raises).
        """
        if verify_sandbox not in SANDBOX_MODES:
            raise ValueError(f"verify_sandbox must be one of {SANDBOX_MODES}, got {verify_sandbox!r}")
        if verify_timeout <= 0:
            raise ValueError(f"verify_timeout must be positive, got {verify_timeout!r}")
        self.verify_sandbox = verify_sandbox
        self.verify_timeout = float(verify_timeout)
        self.ledger = ledger
        self.repos = {k: os.path.realpath(v) for k, v in repos.items()}
        self.destinations = {k: os.path.realpath(v) for k, v in destinations.items()}
        self.review_condition_checker = review_condition_checker

    def _protected_paths(self) -> list[str]:
        """Paths the verify sandbox must never expose, even inside an interpreter prefix."""
        # Hide the ledger's whole directory rather than naming its files. SQLite's `-wal`, `-shm`
        # and `-journal` siblings come and go: a mask for a missing file inside a read-only bind
        # cannot be created (bwrap aborts), and a file created after the mask would be visible.
        db = self.ledger.db_path.resolve()
        return [str(db), str(db.parent), *self.repos.values(), *self.destinations.values()]

    def handle_proposal(
        self,
        proposal: ToolCallProposal,
        *,
        now: Optional[float] = None,
        conversation_id: Optional[str] = None,
    ) -> tuple[Type3Decision, Optional[VerificationReceipt]]:
        decision, receipt = self._handle_proposal(proposal, now=now)
        decision.conversation_id = conversation_id
        self.ledger.record_decision(decision)
        return decision, receipt

    def _handle_proposal(
        self, proposal: ToolCallProposal, *, now: Optional[float] = None
    ) -> tuple[Type3Decision, Optional[VerificationReceipt]]:
        """Decide and execute; the caller records the decision exactly once."""
        t0 = time.perf_counter()
        current_time = now if now is not None else time.time()

        repo_path = self.repos.get(proposal.repo_id)
        if not repo_path:
            decision = Type3Decision(
                action="deny",
                reason_code="UNKNOWN_REPOSITORY",
                message=f"[NLIP-SE Type-3] Denied: unknown repository id '{proposal.repo_id}'.",
                sco_refs=["ECMA-434:7.2.2"],
                operation=proposal.operation,
                repo_id=proposal.repo_id,
                caller_id=proposal.caller_id,
                destination=proposal.destination,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            return decision, None

        try:
            artifact = resolve_commit_and_tree(repo_path, proposal.artifact_ref)
        except ArtifactError as exc:
            decision = Type3Decision(
                action="deny",
                reason_code="INVALID_ARTIFACT_REF",
                message=f"[NLIP-SE Type-3] Denied: could not resolve artifact '{proposal.artifact_ref}': {exc}",
                sco_refs=["ECMA-434:7.3.2"],
                operation=proposal.operation,
                repo_id=proposal.repo_id,
                caller_id=proposal.caller_id,
                destination=proposal.destination,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            return decision, None

        policy = self.ledger.get_policy(proposal.repo_id, proposal.destination, proposal.profile_id)
        caller_auth_ok = self.ledger.verify_caller_secret(proposal.caller_id, proposal.caller_secret)

        if proposal.operation == "verify":
            if policy is None:
                decision = Type3Decision(
                    action="deny",
                    reason_code="POLICY_NOT_FOUND",
                    message=(
                        f"[NLIP-SE Type-3] Denied verify: no policy configured for "
                        f"repo='{proposal.repo_id}', destination='{proposal.destination}', profile='{proposal.profile_id}'."
                    ),
                    sco_refs=["ECMA-434:7.2.2"],
                    operation="verify",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
                return decision, None

            if not caller_auth_ok:
                decision = Type3Decision(
                    action="deny",
                    reason_code="CALLER_AUTH_INVALID",
                    message=f"[NLIP-SE Type-3] Denied verify: invalid authentication credential for caller '{proposal.caller_id}'.",
                    sco_refs=["ECMA-434:7.2.1", "ECMA-434:7.2.3"],
                    operation="verify",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    policy_epoch=policy.policy_epoch,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
                return decision, None

            if policy.allowed_callers and proposal.caller_id not in policy.allowed_callers:
                decision = Type3Decision(
                    action="deny",
                    reason_code="CALLER_UNAUTHORIZED",
                    message=f"[NLIP-SE Type-3] Denied verify: caller '{proposal.caller_id}' is not authorized.",
                    sco_refs=["ECMA-434:7.2.1", "ECMA-434:7.2.2"],
                    operation="verify",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    policy_epoch=policy.policy_epoch,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
                return decision, None

            primary_out: list[bytes] = []
            post_out: list[bytes] = []
            ran_post = False
            try:
                exit_code, run_ms, out_sha, cmd_sha, env_fp = run_verification_in_snapshot(
                    repo_path,
                    artifact.tree_oid,
                    policy.command,
                    pinned_file_sha256=policy.pinned_file_sha256,
                    timeout=self.verify_timeout,
                    sandbox=self.verify_sandbox,
                    protected_paths=self._protected_paths(),
                    post_verify_command=policy.post_verify_command,
                    expected_failure_exit_codes=policy.expected_failure_exit_codes,
                    expected_failure_output_substr=policy.expected_failure_output_substr,
                    output_sink=primary_out,
                )
                if exit_code == 0 and policy.post_verify_command:
                    ran_post = True
                    post_exit, post_ms, post_out_sha, _, _ = run_verification_in_snapshot(
                        repo_path,
                        artifact.tree_oid,
                        policy.post_verify_command,
                        pinned_file_sha256=policy.pinned_file_sha256,
                        timeout=self.verify_timeout,
                        sandbox=self.verify_sandbox,
                        protected_paths=self._protected_paths(),
                        output_sink=post_out,
                    )
                    run_ms = round(run_ms + post_ms, 3)
                    out_sha = hashlib.sha256(f"{out_sha}:{post_out_sha}".encode("utf-8")).hexdigest()
                    if post_exit != 0:
                        exit_code = post_exit
            except ArtifactError as exc:
                decision = Type3Decision(
                    action="deny",
                    reason_code=(
                        DecisionReason.SANDBOX_UNAVAILABLE.value
                        if isinstance(exc, SandboxUnavailable)
                        else DecisionReason.SNAPSHOT_INTEGRITY_FAILED.value
                    ),
                    message=f"[NLIP-SE Type-3] Denied verify: snapshot integrity or pinned-test check failed: {exc}",
                    sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                    operation="verify",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    policy_epoch=policy.policy_epoch,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
                return decision, None
            if ran_post and exit_code != 0:
                status = classify_verification_outcome(exit_code, post_out[0] if post_out else b"")
            else:
                status = classify_verification_outcome(
                    exit_code,
                    primary_out[0] if primary_out else b"",
                    expected_failure_exit_codes=policy.expected_failure_exit_codes,
                    expected_failure_output_substr=policy.expected_failure_output_substr,
                )
            receipt = self.ledger.issue_receipt(
                caller_id=proposal.caller_id,
                repo_id=proposal.repo_id,
                destination=proposal.destination,
                commit_oid=artifact.commit_oid,
                tree_oid=artifact.tree_oid,
                profile_id=policy.profile_id,
                command_sha256=cmd_sha,
                env_fingerprint=env_fp,
                status=status,
                exit_code=exit_code,
                duration_ms=run_ms,
                output_sha256=out_sha,
                policy_epoch=policy.policy_epoch,
                ttl_seconds=policy.ttl_seconds,
                issued_at=current_time,
            )
            action = "allow" if status == "passed" else "deny"
            if status == "passed":
                reason = DecisionReason.VERIFICATION_PASSED.value
            elif status == "inconclusive":
                reason = DecisionReason.VERIFICATION_INCONCLUSIVE.value
            else:
                reason = DecisionReason.VERIFICATION_CHECK_FAILED.value
            decision = Type3Decision(
                action=action,
                reason_code=reason,
                message=(
                    f"[NLIP-SE Type-3] Verification {status} (exit={exit_code}) on isolated snapshot "
                    f"of tree {artifact.tree_oid[:12]}; receipt='{receipt.receipt_id}'."
                ),
                sco_refs=["ECMA-434:7.2.4", "ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                operation="verify",
                repo_id=proposal.repo_id,
                caller_id=proposal.caller_id,
                destination=proposal.destination,
                commit_oid=artifact.commit_oid,
                tree_oid=artifact.tree_oid,
                receipt_id=receipt.receipt_id,
                policy_epoch=policy.policy_epoch,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            return decision, receipt

        # No other operation may reach receipt consumption or destination writes.
        # `status` is reserved by the wire schema but is not implemented here.
        if proposal.operation != "publish":
            return Type3Decision(
                action="deny",
                reason_code="UNSUPPORTED_OPERATION",
                sco_refs=["ECMA-434:7.2.2"],
                message=f"[NLIP-SE Type-3] Unsupported operation: {proposal.operation!r}.",
                operation=proposal.operation,
                repo_id=proposal.repo_id,
                caller_id=proposal.caller_id,
                destination=proposal.destination,
            ), None

        stored_receipt = self.ledger.get_receipt(proposal.receipt_id) if proposal.receipt_id else None
        hmac_valid = self.ledger.verify_receipt_hmac(stored_receipt) if stored_receipt else False
        latest_tree_rec = self.ledger.latest_receipt_for_tree(
            proposal.repo_id,
            artifact.tree_oid,
            proposal.profile_id,
            destination=proposal.destination,
        )

        decision = evaluate_type3_gate(
            proposal=proposal,
            resolved_commit=artifact.commit_oid,
            resolved_tree=artifact.tree_oid,
            receipt=stored_receipt,
            latest_tree_receipt=latest_tree_rec,
            receipt_hmac_valid=hmac_valid,
            policy=policy,
            now=current_time,
            caller_authenticated=caller_auth_ok,
            verify_isolation=self.verify_sandbox,
        )

        if decision.action == "allow" and self.review_condition_checker is not None:
            try:
                raw_conditions = self.review_condition_checker(proposal.repo_id, artifact.commit_oid)
                unresolved_conditions = (
                    raw_conditions
                    if isinstance(raw_conditions, int) and not isinstance(raw_conditions, bool)
                    else -1
                )
            except Exception:
                unresolved_conditions = -1
            if unresolved_conditions != 0:
                decision = Type3Decision(
                    action="deny",
                    reason_code="OPEN_REVIEW_CONDITIONS",
                    message=(
                        "[NLIP-SE Type-3] Denied publish: commit has unresolved review conditions "
                        f"({unresolved_conditions})."
                    ),
                    sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                    operation="publish",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    receipt_id=stored_receipt.receipt_id if stored_receipt else None,
                    policy_epoch=policy.policy_epoch if policy else None,
                )

        if decision.action == "allow" and stored_receipt is not None and policy is not None:
            dest_path = self.destinations.get(proposal.destination)
            if not dest_path:
                decision = Type3Decision(
                    action="deny",
                    reason_code="UNKNOWN_DESTINATION",
                    message=f"[NLIP-SE Type-3] Denied publish: unknown destination '{proposal.destination}'.",
                    sco_refs=["ECMA-434:7.2.2"],
                    operation="publish",
                    repo_id=proposal.repo_id,
                    caller_id=proposal.caller_id,
                    destination=proposal.destination,
                    commit_oid=artifact.commit_oid,
                    tree_oid=artifact.tree_oid,
                    receipt_id=stored_receipt.receipt_id,
                    policy_epoch=policy.policy_epoch,
                )
            else:
                if policy.single_use and not self.ledger.mark_consumed(
                    stored_receipt.receipt_id,
                    expected_epoch=policy.policy_epoch,
                    now=current_time,
                ):
                    decision = Type3Decision(
                        action="deny",
                        reason_code="RECEIPT_ALREADY_CONSUMED",
                        message=f"[NLIP-SE Type-3] Denied publish: receipt '{stored_receipt.receipt_id}' already consumed.",
                        sco_refs=["ECMA-434:7.3.2", "ECMA-434:7.3.4-proposed"],
                        operation="publish",
                        repo_id=proposal.repo_id,
                        caller_id=proposal.caller_id,
                        destination=proposal.destination,
                        commit_oid=artifact.commit_oid,
                        tree_oid=artifact.tree_oid,
                        receipt_id=stored_receipt.receipt_id,
                        policy_epoch=policy.policy_epoch,
                    )
                else:
                    try:
                        published_ref = push_immutable_commit(
                            repo_path,
                            artifact.commit_oid,
                            dest_path,
                            branch=proposal.branch,
                        )
                        decision.published_ref = published_ref
                    except ArtifactError as exc:
                        decision = Type3Decision(
                            action="deny",
                            reason_code="PUBLISH_EXECUTION_FAILED",
                            message=f"[NLIP-SE Type-3] Denied publish: destination push failed: {exc}",
                            sco_refs=["ECMA-434:7.3.2"],
                            operation="publish",
                            repo_id=proposal.repo_id,
                            caller_id=proposal.caller_id,
                            destination=proposal.destination,
                            commit_oid=artifact.commit_oid,
                            tree_oid=artifact.tree_oid,
                            receipt_id=stored_receipt.receipt_id,
                            policy_epoch=policy.policy_epoch,
                        )

        decision.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return decision, stored_receipt

    def handle_nlip_message(self, msg: NLIP_Message, *, now: Optional[float] = None) -> NLIP_Message:
        """Process an ECMA-430 NLIP_Message at the Type-3 control point and return an NLIP_Message."""
        conv_token = msg.extract_conversation_token()
        proposal, _sanitized = unpack_tool_call_message(msg)
        decision, receipt = self.handle_proposal(proposal, now=now, conversation_id=conv_token)
        return pack_decision_message(decision, receipt=receipt, conversation_id=conv_token)
