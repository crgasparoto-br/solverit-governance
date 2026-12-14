"""Reconcile existing signed decisions; never create a positive decision or merge."""
from __future__ import annotations

import logging
import subprocess

from .m2_transport import Context, admin_policy, positive, require
from .m3_review import collect_input, operator_policy, verify_live
from .m4_record import ObservationBlocked, decision_for, observe_current, revoke_known
from .signed_ledger import SignedGitDecisionLedger
from .decision_ledger import UNRESOLVED
from .m4_backend import CapacityBlocked
from .m4_capacity import delivery_capacity, recovery_capacity

LOGGER = logging.getLogger(__name__)
OPERATION_ERRORS = (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError)


def result(state, pull, *, head=None, watermark=None, reason=None):
    # No approval boolean. A result is a transient observation, not a credential.
    return {"kind": "M4_RECONCILIATION_NOT_AUTHORIZATION", "state": state,
            "pull_request": pull, "ledger_head": head, "watermark": watermark,
            "reason": reason}


def snapshot(ledger, pull):
    head, states, _ = ledger.read()
    return head, states.get(pull, {"watermark": 0, "status": "empty", "decision": None})


def block_known(ledger, pull, watermark, reason):
    """Compensate only a previously authenticated observation, once."""
    with recovery_capacity(None, ledger):
        return _block_known(ledger, pull, watermark, reason)


def _block_known(ledger, pull, watermark, reason):
    if not watermark:
        return result("BLOCKED_UNKNOWN", pull, reason=reason)
    try:
        revoke_known(ledger, pull, watermark)
        head, state = snapshot(ledger, pull)
        if state["watermark"] > watermark:
            return result("SUPERSEDED", pull, head=head, watermark=state["watermark"], reason=reason)
        if state["watermark"] == watermark and state["status"] == "revoked":
            return result("REVOKED", pull, head=head, watermark=watermark, reason=reason)
    except OPERATION_ERRORS as exc:
        LOGGER.warning("Revocation unconfirmed: %s", type(exc).__name__)
    return result("BLOCKED_UNKNOWN", pull, watermark=watermark, reason="revocation_unconfirmed")


def reconcile_current(product_api, ledger: SignedGitDecisionLedger, context: Context,
                      artifact_id: int | None = None, raw: bytes | None = None):
    """Revalidate one exact delivery, using the same M2/M3 validators as recording.

    A missing/expired artifact or any failure invalidates a known current
    decision if a compensating signed append can be read back. If the ledger
    itself is unreadable, withhold all writes and return BLOCKED_UNKNOWN.
    """
    try:
        with delivery_capacity(product_api, ledger, context, artifact_id, raw, "reconcile"):
            return _reconcile_current(product_api, ledger, context, artifact_id, raw)
    except CapacityBlocked:
        # Early capacity refusal is not a semantic rejection or approval.
        # No current-observed result or new decision may follow this path.
        return result("BLOCKED_CAPACITY", context.pull_number, reason="capacity_admission_failed")


def _reconcile_current(product_api, ledger, context, artifact_id, raw):
    require(isinstance(ledger, SignedGitDecisionLedger), "signed ledger required")
    pull = positive(context.pull_number)
    try:
        _head, state = snapshot(ledger, pull)
    except OPERATION_ERRORS as exc:
        LOGGER.warning("Ledger read unavailable: %s", type(exc).__name__)
        return result("BLOCKED_UNKNOWN", pull, reason="ledger_read_unavailable")
    watermark = state["watermark"]
    if (state.get("integration") or {}).get("state") in UNRESOLVED:
        # A consumed review is not an invalid review merely because a send is
        # unresolved. Reconcile the integration result before generic review work.
        return result("INTEGRATION_UNRESOLVED", pull, head=_head, watermark=watermark,
                      reason="integration_requires_readback")
    try:
        evidence_policy, _ = admin_policy()
        policy, operator_sha = operator_policy()
        selected, body_sha = observe_current(product_api, ledger, evidence_policy["repository"], pull, policy,
                                              revoke_invalid=False)
        head, current = snapshot(ledger, pull)
        if current["watermark"] != selected["id"]:
            return result("SUPERSEDED", pull, head=head, watermark=current["watermark"],
                          reason="observation_changed")
        if current["status"] != "decided":
            return result("NO_CURRENT_DECISION", pull, head=head, watermark=current["watermark"],
                          reason="new_or_unvalidated_review")
        watermark = current["watermark"]
        require(type(artifact_id) is int and artifact_id > 0 and isinstance(raw, bytes),
                "exact prior evidence is required for reconciliation")
        review_input = collect_input(product_api, context, artifact_id, raw)
        receipt = verify_live(product_api, review_input, policy, watermark)
        require(receipt["review_body_sha256"] == body_sha, "observed review changed")
        expected = decision_for(review_input, receipt, context, watermark, operator_sha)
        require(current["decision"] == expected, "signed decision does not match live delivery")
        require(collect_input(product_api, context, artifact_id, raw) == review_input
                and verify_live(product_api, review_input, policy, watermark) == receipt,
                "delivery or review changed during reconciliation")
        head, observed = snapshot(ledger, pull)
        require(observed["status"] == "decided" and observed["decision"] == expected
                and observed["watermark"] == watermark, "ledger changed during reconciliation")
        return result("CURRENT_OBSERVED", pull, head=head, watermark=watermark)
    except ObservationBlocked as exc:
        # Observation and compensation have one owner in this path.
        return block_known(ledger, pull, exc.watermark, "observed_review_invalid")
    except OPERATION_ERRORS as exc:
        LOGGER.warning("Live revalidation failed: %s", type(exc).__name__)
        # Revoke only the last known watermark. A competing newer observation
        # cannot be revoked by this stale run. Unknown is always blocking.
        return block_known(ledger, pull, watermark, "live_revalidation_failed")
