"""Inactive M4c integration candidate.

This is a library with injected authenticated REST boundaries, not a deployed
writer. The existing controller hard stop remains in force. Only an independently
reviewed, protected runtime may ever connect live credentials to this service.
"""
from __future__ import annotations

import argparse
import json
import secrets
from pathlib import Path

from .controller import (
    Blocked, CHECK_NAME, check_origin_matches, ensure_pending_check, finish_check,
    strict_json,
)
from .decision_ledger import DIGEST, SHA, UNRESOLVED, integration_blocked, review_observation_pending
from .m2_transport import ADMIN, ROOT, Context, admin_policy, positive, require, target
from .m3_review import collect_input, operator_policy, verify_live
from .m4_record import decision_for, event
from .m4_review_observation import observe_after_send
from .m4_reconcile import OPERATION_ERRORS, reconcile_current
from .m4_capacity import delivery_capacity, recovery_capacity, require_send_capacity
from .signed_ledger import SignedGitDecisionLedger

POLICY_PATH = ROOT / "policy/integration.json"
REPO = "crgasparoto-br/solverskills"
TECHNICAL = {"Structure and tests": 15368, "Offline authorization tests": 15368}
PINS = {"product_repository_id", "approval_app_id", "executor_actor_id",
        "substantive_ruleset_id", "substantive_ruleset_sha256",
        "exclusive_ruleset_id", "exclusive_ruleset_sha256"}
RULE_FIELDS = ("id", "source", "source_type", "target", "enforcement",
               "conditions", "bypass_actors", "rules")


def load_integration(path: Path = POLICY_PATH):
    policy = strict_json(path.read_bytes(), limit=16384)
    require(set(policy) == PINS | {"schema_version", "enabled", "repository", "base_ref"}
            and type(policy["schema_version"]) is int and policy["schema_version"] == 1
            and type(policy["enabled"]) is bool and policy["repository"] == REPO
            and policy["base_ref"] == "main", "integration policy differs")
    if not policy["enabled"]:
        require(all(policy[k] is None for k in PINS), "inactive integration has live pins")
        return policy
    for key in PINS:
        if key.endswith("_sha256"):
            require(isinstance(policy[key], str) and DIGEST.fullmatch(policy[key]), "invalid rule pin")
        else:
            positive(policy[key])
    require(policy["substantive_ruleset_id"] != policy["exclusive_ruleset_id"]
            and policy["approval_app_id"] != 15368, "independent rules and App required")
    return policy


def rule_material(row):
    require(isinstance(row, dict) and all(k in row for k in RULE_FIELDS),
            "incomplete ruleset readback (including bypass actors)")
    return {k: row[k] for k in RULE_FIELDS}


def rule_digest(row):
    from .m4_record import hash_value
    return hash_value(rule_material(row))


def protection_readback(api, policy):
    """Verify the proposed two-layer shape, not that GitHub enforces exclusivity."""
    require(policy["enabled"] is True, "integration is inactive")
    prefix = f"/repos/{policy['repository']}"
    repo = api.request(prefix)
    require(repo.get("id") == policy["product_repository_id"]
            and repo.get("full_name") == policy["repository"]
            and repo.get("allow_auto_merge") is False
            and repo.get("allow_merge_commit") is True, "product settings differ")
    layers = {}
    for name in ("substantive", "exclusive"):
        rule_id = policy[name + "_ruleset_id"]
        row = rule_material(api.request(f"{prefix}/rulesets/{rule_id}"))
        require(row["id"] == rule_id and row["source"] == policy["repository"]
                and row["source_type"] == "Repository" and row["target"] == "branch"
                and row["enforcement"] == "active"
                and row["conditions"] == {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}
                and rule_digest(row) == policy[name + "_ruleset_sha256"],
                "ruleset material or pin differs")
        require(type(row["rules"]) is list and all(type(rule) is dict for rule in row["rules"]),
                "invalid ruleset inventory")
        layers[name] = row
    substantive, exclusive = layers["substantive"], layers["exclusive"]
    require(substantive["bypass_actors"] == [], "substantive protections have a bypass")
    require(exclusive["bypass_actors"] == [{"actor_id": policy["approval_app_id"],
                                             "actor_type": "Integration",
                                             "bypass_mode": "pull_request"}],
            "exclusive layer does not name only the dedicated App")
    require(exclusive["rules"] in ([{"type": "update"}],
                                  [{"type": "update", "parameters": {
                                      "update_allows_fetch_and_merge": False}}]),
            "exclusive layer contains other rules")
    rules = {rule["type"]: rule for rule in substantive["rules"]}
    require(len(rules) == len(substantive["rules"])
            and set(rules) == {"deletion", "non_fast_forward", "pull_request", "required_status_checks"},
            "substantive rule inventory differs")
    pull = rules["pull_request"].get("parameters") or {}
    require("merge" in pull.get("allowed_merge_methods", []), "merge commit is not allowed")
    checks = rules["required_status_checks"].get("parameters") or {}
    required = checks.get("required_status_checks")
    expected = {**TECHNICAL, CHECK_NAME: policy["approval_app_id"]}
    require(checks.get("strict_required_status_checks_policy") is True
            and checks.get("do_not_enforce_on_create") is False
            and type(required) is list and len(required) == len(expected)
            and {row["context"]: row["integration_id"] for row in required} == expected,
            "strict required checks differ")
    # The effective endpoint includes rules from all applicable rulesets.
    effective = api.pages(f"{prefix}/rules/branches/main")
    from .controller import canonical
    material = []
    for name, row in layers.items():
        for rule in row["rules"]:
            material.append({**rule, "ruleset_id": row["id"],
                             "ruleset_source": row["source"], "ruleset_source_type": row["source_type"]})
    require(sorted(map(canonical, effective)) == sorted(map(canonical, material)),
            "effective rules differ from the pinned layers")
    return expected


def live_material(api, context, artifact_id, raw, comment_id):
    evidence_policy, _ = admin_policy()
    policy, operator_sha = operator_policy()
    review_input = collect_input(api, context, artifact_id, raw)
    receipt = verify_live(api, review_input, policy, comment_id)
    identity = target(api, evidence_policy, context)
    require(all(identity.get(k) == v for k, v in review_input["packet"]["identity"].items()
                if k != "policy_sha256"), "material identity changed")
    require(identity["head_tree_sha"] == identity["tree_sha"],
            "tested HEAD tree differs from preview tree; new evidence required")
    decision = decision_for(review_input, receipt, context, comment_id, operator_sha)
    return identity, decision


def live_base(api, identity):
    prefix = "/repos/" + identity["repository"]
    branch = api.request(f"{prefix}/git/ref/heads/main")
    require(branch.get("ref") == "refs/heads/main"
            and (branch.get("object") or {}).get("sha") == identity["base_sha"],
            "product base changed")
    pr = api.request(f"{prefix}/pulls/{identity['pull_request']}")
    require(pr.get("number") == identity["pull_request"] and pr.get("state") == "open"
            and pr.get("draft") is False and pr.get("mergeable") is True
            and pr.get("merge_commit_sha") == identity["merge_preview_sha"]
            and (pr.get("head") or {}).get("sha") == identity["head_sha"]
            and (pr.get("base") or {}).get("sha") == identity["base_sha"],
            "live PR is not the exact mergeable delivery")


def verify_checks(api, identity, required, *, own_check=None):
    prefix = "/repos/" + identity["repository"]
    checks = api.pages(f"{prefix}/commits/{identity['head_sha']}/check-runs?filter=latest",
                       field="check_runs")
    for name, app_id in required.items():
        if name == CHECK_NAME and own_check is None:
            continue
        matches = [row for row in checks if row.get("name") == name]
        require(len(matches) == 1 and (matches[0].get("app") or {}).get("id") == app_id
                and matches[0].get("head_sha") == identity["head_sha"]
                and matches[0].get("status") == "completed"
                and matches[0].get("conclusion") == "success"
                and (name != CHECK_NAME or matches[0].get("id") == own_check),
                "required check is absent, stale, ambiguous or not successful")


def reserved_state(ledger, pull, reservation):
    head, states, _ = ledger.read()
    state = states.get(pull) or {}
    attempt = state.get("integration") or {}
    require(attempt.get("state") == "reserved" and attempt.get("reservation") == reservation
            and state.get("status") == "consumed" and state.get("watermark") == reservation["comment_id"],
            "integration reservation was revoked, superseded or replaced")
    return head


def settle(ledger, reservation, kind, **fields):
    with recovery_capacity(None, ledger):
        return _settle(ledger, reservation, kind, **fields)


def _settle(ledger, reservation, kind, **fields):
    row = event(kind, reservation["pull_request"], reservation["comment_id"],
                reservation_operation=reservation["operation"], **fields)
    ledger.append(row)
    head, states, _ = ledger.read()
    attempt = states[reservation["pull_request"]]["integration"]
    require(attempt["state"] == kind and attempt["resolution"] == row,
            "integration resolution readback differs")
    return head


def outcome(state, pull, **fields):
    return {"kind": "M4_INTEGRATION_CANDIDATE_RESULT", "state": state,
            "pull_request": pull, **fields}


def confirmed_outcome(pull, head, attempt, review_state):
    """Keep merge fact separate from review uncertainty in the signed history."""
    if attempt.get("invalidation"):
        state, review_state = "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION", "INVALIDATED"
    elif review_observation_pending(attempt) or review_state == "UNKNOWN":
        state, review_state = "MERGE_CONFIRMED_REVIEW_UNKNOWN", "UNKNOWN"
    else:
        require(review_state == "UNCHANGED_OBSERVED", "review observation is not complete")
        state = "MERGE_CONFIRMED"
    return outcome(state, pull, merge_sha=attempt["resolution"]["merge_sha"],
                   ledger_head=head, review_state=review_state)


def reconcile_sent(api, ledger, pull, *, response_sha=None):
    """Reconcile actual merge and review observations; never send a merge."""
    with recovery_capacity(api, ledger):
        return _reconcile_sent(api, ledger, pull, response_sha=response_sha)


def _reconcile_sent(api, ledger, pull, *, response_sha=None):
    positive(pull)
    attempt = {}
    try:
        _head, states, _ = ledger.read()
        attempt = (states.get(pull) or {}).get("integration") or {}
        if attempt.get("state") not in UNRESOLVED | {"merge_confirmed"}:
            return outcome("NO_UNRESOLVED_ATTEMPT", pull)
        reservation = attempt["reservation"]
        if attempt["state"] == "reserved":
            return outcome("MERGE_OUTCOME_UNKNOWN", pull, reservation=reservation["operation"])
        if attempt["state"] == "merge_confirmed":
            review_state = observe_after_send(api, ledger, attempt, followup=True)
            final_head, states, _ = ledger.read()
            final = states[pull]["integration"]
            require(final["reservation"] == reservation and final["state"] == "merge_confirmed",
                    "confirmed integration changed during follow-up")
            return confirmed_outcome(pull, final_head, final, review_state)
        # Read actual review even if the send acknowledgement was lost or the
        # PR is not yet merged. A deleted or edited comment must not disappear
        # simply because a generic review worker refuses a consumed decision.
        review_state = observe_after_send(api, ledger, attempt)
        prefix = "/repos/" + REPO
        pr = api.request(f"{prefix}/pulls/{pull}")
        if pr.get("merged") is not True:
            return outcome("MERGE_OUTCOME_UNKNOWN", pull, reservation=reservation["operation"],
                           review_state=review_state)
        merged_sha = pr.get("merge_commit_sha")
        require(pr.get("number") == pull and pr.get("state") == "closed"
                and (pr.get("head") or {}).get("sha") == reservation["head_sha"]
                and (pr.get("head") or {}).get("repo", {}).get("full_name") == REPO
                and (pr.get("base") or {}).get("repo", {}).get("full_name") == REPO
                and (pr.get("base") or {}).get("ref") == "main"
                and (pr.get("merged_by") or {}).get("id") == reservation["executor_actor_id"]
                and isinstance(merged_sha, str) and SHA.fullmatch(merged_sha)
                and (response_sha is None or response_sha == merged_sha),
                "merged PR does not match reserved executor or identity")
        commit = api.request(f"{prefix}/git/commits/{merged_sha}")
        marker = "SolverIT-Integration: " + reservation["operation"]
        require(commit.get("sha") == merged_sha
                and [row.get("sha") for row in commit.get("parents", [])]
                == [reservation["base_sha"], reservation["head_sha"]]
                and (commit.get("tree") or {}).get("sha") == reservation["tree_sha"]
                and isinstance(commit.get("message"), str) and marker in commit["message"].splitlines(),
                "merge result does not match exact reserved material")
        current = ledger.read()[1][pull]["integration"]
        require(current["reservation"] == reservation and current["state"] == "sending",
                "integration changed during merge readback")
        review_state = observe_after_send(api, ledger, current)
        settle(ledger, reservation, "merge_confirmed", merge_sha=merged_sha)
        head, states, _ = ledger.read()
        final = states[pull]["integration"]
        require(final["reservation"] == reservation and final["state"] == "merge_confirmed",
                "integration settlement changed")
        return confirmed_outcome(pull, head, final, review_state)
    except OPERATION_ERRORS:
        # An unreadable review is not proof of deletion or of continued validity.
        # Leave an unresolved send or missing follow-up available for readback;
        # do not retry the merge or falsely report clean success.
        state = ("MERGE_CONFIRMED_REVIEW_UNKNOWN" if attempt.get("state") == "merge_confirmed"
                 else "MERGE_OUTCOME_UNKNOWN")
        return outcome(state, pull, reason="review_or_merge_readback_unconfirmed",
                       review_state="UNKNOWN")


def execute_candidate(product_api, rules_api, check_api, merge_api,
                      ledger: SignedGitDecisionLedger, policy, context: Context,
                      artifact_id: int, raw: bytes, comment_id: int):
    """One irreversible send fence, exercised offline, no live credential wiring.

    A new invocation can never reuse an unresolved or consumed reservation.
    The exact positive check is only a companion to the exclusive executor;
    it is not itself a durable permission. No exception causes a merge retry.
    """
    with delivery_capacity(product_api, ledger, context, artifact_id, raw, "integrate", comment_id):
        return _execute_candidate(product_api, rules_api, check_api, merge_api, ledger,
                                  policy, context, artifact_id, raw, comment_id)


def _execute_candidate(product_api, rules_api, check_api, merge_api, ledger, policy, context,
                       artifact_id, raw, comment_id):
    require(policy["enabled"] is True and policy["repository"] == REPO,
            "integration is inactive")
    require(isinstance(ledger, SignedGitDecisionLedger), "signed ledger required")
    pull = positive(context.pull_number)
    comment_id = positive(comment_id)
    head, states, _ = ledger.read()
    require(not any(integration_blocked(state.get("integration") or {})
                    for state in states.values()), "an integration outcome remains unresolved")
    observed = reconcile_current(product_api, ledger, context, artifact_id, raw)
    require(observed["state"] == "CURRENT_OBSERVED" and observed["watermark"] == comment_id,
            "no current reconciled decision")
    identity, decision = live_material(product_api, context, artifact_id, raw, comment_id)
    required = protection_readback(rules_api, policy)
    live_base(product_api, identity)
    verify_checks(product_api, identity, required)
    head, states, _ = ledger.read()
    state = states.get(pull) or {}
    require(state.get("status") == "decided" and state.get("decision") == decision,
            "signed decision is not current")
    reservation = event("reserve", pull, comment_id, decision_operation=decision["operation"],
                        attempt_nonce=secrets.token_hex(16), identity_sha256=decision["identity_sha256"],
                        base_sha=identity["base_sha"], head_sha=identity["head_sha"],
                        tree_sha=identity["tree_sha"], merge_preview_sha=identity["merge_preview_sha"],
                        executor_actor_id=policy["executor_actor_id"])
    require_send_capacity(product_api, ledger)
    ledger.append(reservation, require_new=True, expected_head=head)
    check = None
    receipt = {"reservation_operation": reservation["operation"],
               "decision_operation": decision["operation"], "identity_sha256": decision["identity_sha256"],
               "evidence_sha256": decision["evidence_sha256"], "policy_sha256": decision["policy_sha256"],
               "review_comment_id": comment_id, "review_sha256": decision["review_sha256"],
               "disposition": "EXCLUSIVE_EXECUTOR_ONLY"}
    details = f"https://github.com/{ADMIN}/actions/runs/{context.run_id}"
    external_id = "solverit-m4c:" + reservation["operation"]
    app_id = policy["approval_app_id"]
    try:
        require(live_material(product_api, context, artifact_id, raw, comment_id) == (identity, decision),
                "delivery changed before check")
        reserved_state(ledger, pull, reservation)
        require_send_capacity(product_api, ledger)
        check = ensure_pending_check(check_api, repository=REPO, head_sha=identity["head_sha"],
                                     app_id=app_id, external_id=external_id, details_url=details)
        require_send_capacity(product_api, ledger)
        finish_check(check_api, check, repository=REPO, app_id=app_id, conclusion="success",
                     receipt=receipt, details_url=details)
        readback = product_api.request(f"/repos/{REPO}/check-runs/{check.check_id}")
        require(check_origin_matches(readback, app_id=app_id, head_sha=identity["head_sha"],
                                     external_id=external_id)
                and readback.get("id") == check.check_id and readback.get("status") == "completed"
                and readback.get("conclusion") == "success"
                and strict_json(readback["output"]["text"].encode()) == receipt,
                "exact successful check receipt was not read back")
        require(live_material(product_api, context, artifact_id, raw, comment_id) == (identity, decision),
                "delivery changed before send")
        require(protection_readback(rules_api, policy) == required, "protection changed before send")
        verify_checks(product_api, identity, required, own_check=check.check_id)
        live_base(product_api, identity)
        fence_head = reserved_state(ledger, pull, reservation)
    except OPERATION_ERRORS:
        check_withheld = check is None
        if check is not None:
            try:
                finish_check(check_api, check, repository=REPO, app_id=app_id, conclusion="failure",
                             receipt={**receipt, "disposition": "ABORTED_BEFORE_SEND"}, details_url=details)
                check_withheld = True
            except OPERATION_ERRORS:
                pass
        try:
            settle(ledger, reservation, "aborted_before_send")
        except OPERATION_ERRORS:
            return outcome("BLOCKED_UNKNOWN", pull, reason="aborted_before_send_settlement_unconfirmed")
        return outcome("BLOCKED_BEFORE_SEND" if check_withheld else "BLOCKED_UNKNOWN", pull,
                       reason="pre_send_revalidation_failed")
    # The send transition is a distinct signed, compare-and-append operation.
    # It arbitrates a competing observe/revoke before any external request.
    # A failed or uncertain acknowledgement never permits this process to send.
    send_event = event("send_started", pull, comment_id,
                       reservation_operation=reservation["operation"])
    try:
        require_send_capacity(product_api, ledger)
        ledger.append(send_event, require_new=True, expected_head=fence_head)
        # If the normal budget expired after the signed start, do NOT send;
        # the start remains uncertain to future invocations and cannot retry.
        require_send_capacity(product_api, ledger)
    except OPERATION_ERRORS:
        try:
            finish_check(check_api, check, repository=REPO, app_id=app_id, conclusion="failure",
                         receipt={**receipt, "disposition": "SEND_FENCE_UNCONFIRMED"}, details_url=details)
        except OPERATION_ERRORS:
            return outcome("BLOCKED_UNKNOWN", pull, reason="send_fence_and_check_unconfirmed")
        try:
            with recovery_capacity(product_api, ledger):
                _head, current, _ops = ledger.read()
                attempt = current[pull]["integration"]
                if attempt["state"] == "reserved" and attempt["reservation"] == reservation:
                    settle(ledger, reservation, "aborted_before_send")
                    return outcome("BLOCKED_BEFORE_SEND", pull, reason="send_fence_not_acquired")
        except OPERATION_ERRORS:
            pass
        return outcome("BLOCKED_UNKNOWN", pull, reason="send_fence_outcome_unconfirmed")
    # The only send site. The durable start orders known ledger events, not
    # GitHub-side comments or configuration changes after this point. Such a
    # change can still race the external request; never claim atomic revocation.
    response_sha = None
    try:
        response = merge_api.request(f"/repos/{REPO}/pulls/{pull}/merge", method="PUT",
                                     data={"sha": identity["head_sha"], "merge_method": "merge",
                                           "commit_title": f"Merge pull request #{pull}",
                                           "commit_message": "SolverIT-Integration: " + reservation["operation"]})
        if response.get("merged") is True:
            value = response.get("sha")
            require(isinstance(value, str) and SHA.fullmatch(value), "merge response SHA invalid")
            response_sha = value
    except OPERATION_ERRORS:
        # An error may mean the server accepted the request. Never retry.
        pass
    return reconcile_sent(product_api, ledger, pull, response_sha=response_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", required=True)
    parser.parse_args()
    policy = load_integration()
    if policy["enabled"]:
        raise Blocked("live integration is not installed or independently proven")
    print(json.dumps({"state": "INACTIVE", "executor_enabled": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
