"""Post-send observation of the exact GitHub review, not a new authorization.

Detect externally observable deletion, editing or supersession after the
signed send fence. Only digests and identifiers enter the signed ledger.
The GitHub API is not a transaction with the ledger; absence of an observed
change is never proof that no intervening change occurred.
"""
from __future__ import annotations

import secrets

from .m2_transport import digest, positive, require
from .m3_review import PREFIX, load_pinned, operator_policy
from .m4_record import event

REPOSITORY = "crgasparoto-br/solverskills"
PREFIX_URL = "/repos/" + REPOSITORY


def authenticated_snapshot(validator, row, pull):
    snapshot = validator.review_snapshot(row, REPOSITORY, pull)
    require(snapshot["url"] == f"https://api.github.com{PREFIX_URL}/issues/comments/{snapshot['id']}"
            and snapshot["issue_url"] == f"https://api.github.com{PREFIX_URL}/issues/{pull}",
            "review origin differs from the exact GitHub PR")
    return snapshot


def observation(reason, row=None):
    return {"reason": reason, "observed_comment_id": row["id"] if row else 0,
            "observed_review_sha256": digest(row["body"].encode()) if row else None}


def inspect_inventory(api, validator, policy, pull, comment, review_sha):
    rows = api.pages(f"{PREFIX_URL}/issues/{pull}/comments")
    require(type(rows) is list and all(type(row) is dict for row in rows),
            "review inventory is malformed")
    ids = [positive(row.get("id")) for row in rows]
    require(len(ids) == len(set(ids)), "review inventory contains duplicate IDs")
    original = next((row for row in rows if row["id"] == comment), None)
    candidates = [row for row in rows if row["id"] > comment and validator.allowed(row, policy)
                  and (row.get("user") or {}).get("type") == "User"
                  and isinstance(row.get("body"), str)
                  and row["body"].startswith((PREFIX, validator.PREFIX))]
    if candidates:
        newer = max(candidates, key=lambda row: row["id"])
        authenticated_snapshot(validator, newer, pull)
        return observation("review_superseded", newer), None
    if original is None:
        return observation("review_missing"), None
    snapshot = authenticated_snapshot(validator, original, pull)
    if not validator.allowed(original, policy):
        return observation("operator_changed"), None
    if (not original["body"].startswith(PREFIX)
            or digest(original["body"].encode()) != review_sha
            or original["created_at"] != original["updated_at"]):
        return observation("review_modified", original), None
    return None, snapshot


def inspect_review(api, reservation, decision):
    pull, comment = reservation["pull_request"], reservation["comment_id"]
    review_sha = decision["review_sha256"]
    policy, _ = operator_policy()
    validator = load_pinned("session_review.py")
    owner = api.request(PREFIX_URL).get("owner")
    require(type(owner) is dict and type(owner.get("id")) is int and owner["id"] > 0
            and isinstance(owner.get("login"), str) and bool(owner["login"])
            and owner.get("type") in {"User", "Organization"}, "operator identity readback malformed")
    if owner["type"] != "User" or not any(
        owner["id"] == item["id"] and owner["login"] == item["login"]
        for item in policy["operators"]
    ):
        return observation("operator_changed")
    invalid, original = inspect_inventory(api, validator, policy, pull, comment, review_sha)
    if invalid is not None:
        # Do not discard a newer review that is deleted before a later read.
        return invalid
    exact = api.request(f"{PREFIX_URL}/issues/comments/{comment}")
    snapshot = authenticated_snapshot(validator, exact, pull)
    require(snapshot["id"] == comment, "review comment readback ID differs")
    if not validator.allowed(exact, policy):
        return observation("operator_changed")
    if (snapshot["created_at"] != snapshot["updated_at"]
            or digest(snapshot["body"].encode()) != review_sha
            or not snapshot["body"].startswith(PREFIX)):
        return observation("review_modified", exact)
    require(snapshot == original, "review readback identity differs")
    invalid, again = inspect_inventory(api, validator, policy, pull, comment, review_sha)
    if invalid is not None:
        return invalid
    require(again == original, "review inventory changed during readback")
    return None


def observe_after_send(api, ledger, attempt, *, followup=False):
    """A clean observation requires a new, acknowledged signed start and finish.

    Only the invocation that acquired the start may complete it after its own
    successful inspection. A restarted invocation may record a newly visible
    invalidation, but may NEVER close an inherited unfinished observation as
    unchanged: the original invocation could have seen now-erased evidence.
    """
    reservation = attempt["reservation"]
    pull, comment = reservation["pull_request"], reservation["comment_id"]
    head, states, _ = ledger.read()
    attempt = states[pull]["integration"]
    require(attempt["reservation"] == reservation
            and attempt["state"] in {"sending", "merge_confirmed"}, "integration has not started")
    require(not followup or attempt["state"] == "merge_confirmed", "follow-up requires confirmed merge")
    if attempt.get("invalidation"):
        return "INVALIDATED"

    decision = attempt["decision"]
    owned_start = None
    if not attempt.get("review_observation"):
        owned_start = event("review_observation_started", pull, comment,
                            reservation_operation=reservation["operation"],
                            observation_nonce=secrets.token_hex(16))
        # No external inspection before exact, successful CAS and readback.
        head = ledger.append(owned_start, require_new=True, expected_head=head)

    invalid = inspect_review(api, reservation, decision)
    if invalid is not None:
        row = event("review_invalidated", pull, comment,
                    reservation_operation=reservation["operation"], **invalid)
        ledger.append(row)
        current = ledger.read()[1][pull]["integration"]
        require(current["reservation"] == reservation and current.get("invalidation") == row,
                "post-send invalidation was not read back")
        return "INVALIDATED"

    if owned_start is None:
        # A normal-looking comment inventory cannot erase prior uncertainty.
        # Keep the signed marker open, even after an exact merge readback.
        current = ledger.read()[1][pull]["integration"]
        require(current["reservation"] == reservation, "review observation reservation changed")
        if current.get("invalidation"):
            return "INVALIDATED"
        return "UNKNOWN"

    completed = event("review_observation_completed", pull, comment,
                      reservation_operation=reservation["operation"],
                      observation_operation=owned_start["operation"],
                      review_sha256=decision["review_sha256"])
    ledger.append(completed, expected_head=head)
    current = ledger.read()[1][pull]["integration"]
    require(current["reservation"] == reservation
            and current.get("last_review_observation") == completed
            and not current.get("review_observation"), "review completion was not read back")
    if current.get("invalidation"):
        return "INVALIDATED"

    if followup and not current.get("review_followup"):
        row = event("review_followup", pull, comment,
                    reservation_operation=reservation["operation"],
                    review_sha256=decision["review_sha256"])
        ledger.append(row)
        current = ledger.read()[1][pull]["integration"]
        require(current["reservation"] == reservation and current.get("review_followup") == row,
                "post-confirmation observation was not read back")
        if current.get("invalidation"):
            return "INVALIDATED"
    require(not current.get("review_observation"), "another review observation remains pending")
    return "UNCHANGED_OBSERVED"
