"""M4a non-authorizing service: observe, revalidate M3, record and read back.

This service is deliberately not deployed as a writer workflow. A separately
reviewed protected ref, genesis, key and exclusive writer are required.
"""
from __future__ import annotations

import hashlib
import subprocess
from typing import Any

from .controller import Blocked, canonical
from .decision_ledger import integration_blocked
from .m2_transport import Context, admin_policy, positive, require
from .m3_review import PREFIX, collect_input, load_pinned, operator_policy, verify_live
from .signed_ledger import SignedGitDecisionLedger
from .m4_capacity import delivery_capacity, recovery_capacity


def hash_value(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def event(kind: str, pull: int, comment: int, **fields: str) -> dict[str, Any]:
    value = {"version": 2, "kind": kind, "pull_request": positive(pull),
             "comment_id": positive(comment), **fields}
    return {**value, "operation": hash_value(value)[:32]}


def read_state(ledger: SignedGitDecisionLedger, pull: int) -> dict[str, Any]:
    return ledger.read()[1].get(pull, {"watermark": 0, "status": "empty", "decision": None})


def revoke_known(ledger: SignedGitDecisionLedger, pull: int, comment: int) -> None:
    with recovery_capacity(None, ledger):
        _revoke_known(ledger, pull, comment)


def _revoke_known(ledger, pull, comment):
    state = read_state(ledger, pull)
    if state["watermark"] != comment or state["status"] == "revoked":
        return
    ledger.append(event("revoke", pull, comment))
    current = read_state(ledger, pull)
    require(current["watermark"] > comment
            or (current["watermark"] == comment and current["status"] == "revoked"),
            "revocation readback differs")


class ObservationBlocked(Blocked):
    """Invalid observed review whose exact watermark may be revoked by the caller."""

    def __init__(self, message: str, watermark: int):
        super().__init__(message)
        self.watermark = watermark


def observe_current(api, ledger: SignedGitDecisionLedger, repository: str, pull: int, policy,
                    *, revoke_invalid: bool = True):
    validator = load_pinned("session_review.py")
    state = read_state(ledger, pull)
    prefix = f"/repos/{repository}"
    owner = api.request(prefix).get("owner") or {}
    require(owner.get("type") == "User" and any(
        owner.get("id") == operator["id"] and owner.get("login") == operator["login"]
        for operator in policy["operators"]), "repository owner differs from operator policy")
    comments = api.pages(f"{prefix}/issues/{pull}/comments")
    candidates = [row for row in comments if validator.allowed(row, policy)
                  and (row.get("user") or {}).get("type") == "User"
                  and isinstance(row.get("body"), str)
                  and row["body"].startswith((PREFIX, validator.PREFIX))]
    require(all(type(row.get("id")) is int and row["id"] > 0 for row in candidates),
            "malformed operator comment ID")
    require(len({row["id"] for row in candidates}) == len(candidates),
            "duplicate operator comment IDs")
    if not candidates or max(row["id"] for row in candidates) < state["watermark"]:
        if revoke_invalid and state["watermark"]:
            revoke_known(ledger, pull, state["watermark"])
        raise ObservationBlocked("observed review is missing; no fallback", state["watermark"])
    selected = max(candidates, key=lambda row: row["id"])
    snapshot = validator.review_snapshot(selected, repository, pull)
    require(snapshot["url"].startswith("https://api.github.com/")
            and snapshot["issue_url"].startswith("https://api.github.com/"),
            "operator comment origin differs")
    comment = selected["id"]
    review_sha = hashlib.sha256(selected["body"].encode()).hexdigest()
    if comment > state["watermark"]:
        ledger.append(event("observe", pull, comment, review_sha256=review_sha))
    state = read_state(ledger, pull)
    require(state["watermark"] == comment and state["status"] in {"observed", "decided"},
            "review was superseded or revoked")
    if (state.get("observed_sha256") != review_sha
            or selected.get("created_at") != selected.get("updated_at")):
        if revoke_invalid:
            revoke_known(ledger, pull, comment)
        raise ObservationBlocked("observed review changed or was edited", comment)
    return selected, review_sha


def decision_for(review_input, receipt, context, comment_id, operator_policy_sha):
    require(receipt["kind"] == "REVIEW_VALIDATED_NOT_AUTHORIZATION"
            and receipt["review_comment_id"] == comment_id
            and receipt["evidence"] == review_input["evidence"],
            "review receipt differs from reconstructed evidence")
    evidence = review_input["evidence"]
    return event("decision", context.pull_number, comment_id,
                 identity_sha256=hash_value(review_input["packet"]["identity"]),
                 policy_sha256=hash_value({"operator": operator_policy_sha,
                                          "evidence": evidence["evidence_policy_sha256"],
                                          "admin_sha": context.admin_sha}),
                 evidence_sha256=hash_value(evidence),
                 review_sha256=receipt["review_body_sha256"], admin_sha=context.admin_sha,
                 evidence_run=context.run_id, evidence_attempt=context.attempt,
                 artifact_id=evidence["artifact_id"])


def record_current(product_api, ledger: SignedGitDecisionLedger, context: Context,
                   artifact_id: int, raw: bytes, comment_id: int) -> dict[str, Any]:
    """Never trust a caller-supplied M3 receipt; reconstruct it through the real path."""
    with delivery_capacity(product_api, ledger, context, artifact_id, raw, "record", comment_id):
        return _record_current(product_api, ledger, context, artifact_id, raw, comment_id)


def _record_current(product_api, ledger, context, artifact_id, raw, comment_id):
    require(isinstance(ledger, SignedGitDecisionLedger), "authenticated signed ledger required")
    positive(comment_id)
    evidence_policy, _ = admin_policy()
    policy, policy_sha = operator_policy()
    pull = context.pull_number
    require(not integration_blocked(read_state(ledger, pull).get("integration") or {}),
            "unresolved integration must be reconciled before recording a decision")
    selected, review_sha = observe_current(product_api, ledger, evidence_policy["repository"], pull, policy)
    require(selected["id"] == comment_id, "explicit review is not the latest observed review")
    try:
        review_input = collect_input(product_api, context, artifact_id, raw)
        receipt = verify_live(product_api, review_input, policy, comment_id)
        require(receipt["review_body_sha256"] == review_sha, "review differs from prior observation")
        require(collect_input(product_api, context, artifact_id, raw) == review_input
                and verify_live(product_api, review_input, policy, comment_id) == receipt,
                "review or evidence changed before recording")
        decision = decision_for(review_input, receipt, context, comment_id, policy_sha)
        ledger.append(decision)
        require(collect_input(product_api, context, artifact_id, raw) == review_input
                and verify_live(product_api, review_input, policy, comment_id) == receipt,
                "review or evidence changed after recording")
        head, states, _operations = ledger.read()
        state = states.get(pull) or {}
        require(state.get("status") == "decided" and state.get("decision") == decision,
                "recorded decision is no longer current")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        # This compensates only the exact observed review, never a newer
        # watermark. No retry of an uncertain append or any integration action.
        try:
            revoke_known(ledger, pull, comment_id)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, KeyError, TypeError) as revoke_error:
            raise Blocked("decision recording failed and revocation is unconfirmed") from revoke_error
        raise Blocked("decision recording blocked") from exc
    return {"kind": "M4_LEDGER_RECORD_NOT_AUTHORIZATION", "ledger_head": head,
            "operation": decision["operation"], "pull_request": pull,
            "comment_id": comment_id, "third_party_identity_proven": False}
