"""Inactive Git-ref decision ledger; callers must authenticate and validate decisions."""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import re
import subprocess
import threading
from typing import Any

from .controller import Blocked, canonical, strict_json
from .m2_transport import ADMIN

REF = "solverit-decision-ledger"
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
OPERATION = re.compile(r"[0-9a-f]{32}\Z")
MAX_EVENTS = 10000
MAX_EVENT_BYTES = 4096
UNRESOLVED = frozenset({"reserved", "sending"})


def review_observation_pending(attempt):
    """An unfinished observation is uncertainty, not a fresh approval."""
    return bool(attempt.get("review_observation") and not attempt.get("invalidation"))


def integration_blocked(attempt):
    return attempt.get("state") in UNRESOLVED or review_observation_pending(attempt)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise Blocked(message)


def _sha(value: Any) -> bool:
    return type(value) is str and SHA.fullmatch(value) is not None


def _digest(value: Any) -> bool:
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _blob_sha(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def apply_event(state: dict[int, dict[str, Any]], event: dict[str, Any]) -> None:
    common = {"version", "operation", "kind", "pull_request", "comment_id"}
    _require(type(event) is dict, "ledger event must be an object")
    kind = event.get("kind")
    version = event.get("version")
    extra = {"identity_sha256", "policy_sha256", "evidence_sha256", "review_sha256"}
    integration_fields = {
        "reserve": {"decision_operation", "attempt_nonce", "identity_sha256", "base_sha",
                    "head_sha", "tree_sha", "merge_preview_sha", "executor_actor_id"},
        "send_started": {"reservation_operation"},
        "merge_confirmed": {"reservation_operation", "merge_sha"},
        "aborted_before_send": {"reservation_operation"},
        "review_invalidated": {"reservation_operation", "reason", "observed_comment_id",
                               "observed_review_sha256"},
        "review_followup": {"reservation_operation", "review_sha256"},
        "review_observation_started": {"reservation_operation", "observation_nonce"},
        "review_observation_completed": {"reservation_operation", "observation_operation",
                                         "review_sha256"},
    }
    locator = {"admin_sha", "evidence_run", "evidence_attempt", "artifact_id"}
    delivery = locator if kind == "decision" and locator & set(event) else set()
    fields = (extra | delivery if kind == "decision" else
              {"review_sha256"} if version == 2 and kind == "observe" else
              integration_fields.get(kind, set()))
    _require(set(event) == common | fields, "invalid ledger event fields")
    _require(type(event["version"]) is int and event["version"] in {1, 2}
             and type(event["operation"]) is str and OPERATION.fullmatch(event["operation"]) is not None
             and type(kind) is str and (kind in {"decision", "observe", "revoke"}
                                        or version == 2 and kind in integration_fields)
             and type(event["pull_request"]) is int and event["pull_request"] > 0
             and type(event["comment_id"]) is int and event["comment_id"] > 0,
             "invalid ledger event")
    number, comment = event["pull_request"], event["comment_id"]
    current = state.setdefault(number, {"watermark": 0, "status": "empty", "decision": None})
    if kind in integration_fields:
        apply_integration_event(state, current, event)
        return
    _require(all(_digest(event[name]) for name in fields - delivery), "invalid event digest")
    if delivery:
        _require(version == 2 and _sha(event["admin_sha"])
                 and all(type(event[key]) is int and event[key] > 0 for key in locator - {"admin_sha"}),
                 "invalid signed evidence locator")
    _require(comment >= current["watermark"], "review watermark cannot decrease")
    attempt = current.get("integration") or {}
    _require(kind != "decision" or not integration_blocked(attempt),
             "a new decision cannot replace an unresolved integration or review observation")
    if kind == "decision":
        if version == 2:
            _require(current["watermark"] == comment and current["status"] == "observed"
                     and current.get("observed_sha256") == event["review_sha256"],
                     "signed decision requires the exact prior observation")
        _require(comment > current["watermark"]
                 or (comment == current["watermark"] and current["status"] == "observed"),
                 "decision must use an eligible review")
        current["decision"] = event.copy()
        current["status"] = "decided"
    elif kind == "observe":
        _require(comment > current["watermark"], "observation must advance the watermark")
        current["decision"] = None
        current["status"] = "observed"
        if version == 2:
            current["observed_sha256"] = event["review_sha256"]
    else:
        current["decision"] = None
        current["status"] = "revoked"
    current["watermark"] = comment
    if attempt.get("state") in {"sending", "merge_confirmed"} and kind in {"observe", "revoke"}:
        # Preserve the first invalidation, including after confirmed integration.
        # This is historical evidence, not cancellation of an external request.
        attempt.setdefault("invalidation", event.copy())
        current["status"] = ("invalidation_pending" if attempt["state"] == "sending" else "revoked")


def apply_integration_event(state, current, event):
    """One globally unresolved send slot. Resolution never lowers the review watermark."""
    kind = event["kind"]
    if kind == "reserve":
        _require(all(_sha(event[k]) for k in ("base_sha", "head_sha", "tree_sha", "merge_preview_sha"))
                 and _digest(event["identity_sha256"])
                 and all(type(event[k]) is str and OPERATION.fullmatch(event[k])
                         for k in ("decision_operation", "attempt_nonce"))
                 and type(event["executor_actor_id"]) is int and event["executor_actor_id"] > 0,
                 "invalid integration reservation")
        _require(not any(integration_blocked(item.get("integration") or {})
                         for item in state.values()), "an integration outcome remains unresolved")
        decision = current.get("decision") or {}
        _require(current["status"] == "decided" and current["watermark"] == event["comment_id"]
                 and decision.get("operation") == event["decision_operation"]
                 and decision.get("identity_sha256") == event["identity_sha256"],
                 "integration reservation requires the current exact decision")
        current["integration"] = {"state": "reserved", "reservation": event.copy(),
                                  "decision": decision.copy()}
        current["status"] = "consumed"
        current["decision"] = None
        return
    attempt = current.get("integration") or {}
    reservation = attempt.get("reservation") or {}
    _require(event["comment_id"] == reservation.get("comment_id")
             and event["reservation_operation"] == reservation.get("operation"),
             "integration event does not match the exact reservation")
    if kind == "review_observation_started":
        _require(attempt.get("state") in {"sending", "merge_confirmed"}
                 and not attempt.get("invalidation") and not attempt.get("review_observation")
                 and type(event["observation_nonce"]) is str
                 and OPERATION.fullmatch(event["observation_nonce"]),
                 "review observation is already pending or integration is ineligible")
        attempt["review_observation"] = event.copy()
        return
    if kind == "review_observation_completed":
        pending = attempt.get("review_observation") or {}
        _require(attempt.get("state") in {"sending", "merge_confirmed"}
                 and not attempt.get("invalidation")
                 and pending.get("operation") == event["observation_operation"]
                 and type(event["observation_operation"]) is str
                 and OPERATION.fullmatch(event["observation_operation"])
                 and _digest(event["review_sha256"])
                 and event["review_sha256"] == attempt["decision"]["review_sha256"],
                 "completion does not bind the exact pending review observation")
        attempt["last_review_observation"] = event.copy()
        attempt.pop("review_observation")
        return
    if kind == "review_invalidated":
        _require(attempt.get("state") in {"sending", "merge_confirmed"}
                 and not attempt.get("invalidation"), "integration already invalidated or not sent")
        reason, observed, digest = (event["reason"], event["observed_comment_id"],
                                    event["observed_review_sha256"])
        _require(type(observed) is int and observed >= 0
                 and ((reason in {"review_missing", "operator_changed"} and observed == 0 and digest is None)
                      or (reason == "review_modified" and observed == event["comment_id"] and _digest(digest))
                      or (reason == "review_superseded" and observed > event["comment_id"] and _digest(digest))),
                 "invalid post-send review observation")
        attempt["invalidation"] = event.copy()
        current["watermark"] = max(current["watermark"], event["comment_id"], observed)
        current["decision"] = None
        current["status"] = ("invalidation_pending" if attempt["state"] == "sending" else "revoked")
        return
    if kind == "review_followup":
        _require(attempt.get("state") == "merge_confirmed" and not attempt.get("invalidation")
                 and not review_observation_pending(attempt)
                 and not attempt.get("review_followup")
                 and _digest(event["review_sha256"])
                 and event["review_sha256"] == attempt["decision"]["review_sha256"],
                 "follow-up must bind the confirmed integration's unchanged review")
        attempt["review_followup"] = event.copy()
        return
    _require(attempt.get("state") in UNRESOLVED, "integration is not unresolved")
    if kind == "send_started":
        _require(attempt["state"] == "reserved"
                 and current["status"] == "consumed"
                 and current["watermark"] == reservation["comment_id"],
                 "send fence lost to a revocation or superseding observation")
        attempt["state"] = "sending"
        attempt["send_started"] = event.copy()
        return
    if kind == "merge_confirmed":
        _require(attempt["state"] == "sending" and _sha(event["merge_sha"]),
                 "merge result requires an authenticated send fence")
    else:
        _require(attempt["state"] == "reserved", "cannot abort an uncertain send")
    attempt["state"] = kind
    attempt["resolution"] = event.copy()
    if current["status"] == "invalidation_pending":
        # Resolution is historical, not resurrection of the consumed decision.
        current["status"] = "revoked"
        current["decision"] = None


class GitDecisionLedger:
    """Append-only Git ledger. A successful replay does not imply a current decision."""

    def __init__(self, api: Any, *, genesis: str, minimum_head: str | None = None,
                 incremental: bool = False):
        _require(_sha(genesis), "pinned ledger genesis is required")
        _require(minimum_head is None or _sha(minimum_head), "invalid pinned history floor")
        self.minimum_head = minimum_head or genesis
        self.api = api
        self.genesis = genesis
        self.prefix = f"/repos/{ADMIN}"
        self._incremental = incremental
        self._replay_lock = threading.RLock()
        self._verified_prefix = None

    def head(self) -> str:
        row = self.api.request(f"{self.prefix}/git/ref/heads/{REF}")
        sha = (row.get("object") or {}).get("sha")
        _require(row.get("ref") == f"refs/heads/{REF}" and _sha(sha),
                 "ledger ref is missing or malformed")
        return sha

    def decode_event(self, raw: bytes, parent: str) -> dict[str, Any]:
        event = strict_json(raw, limit=MAX_EVENT_BYTES)
        _require(canonical(event) == raw, "ledger event is not canonical")
        return event

    def encode_event(self, event: dict[str, Any], parent: str) -> bytes:
        return canonical(event)

    def read(self) -> tuple[str, dict[int, dict[str, Any]], dict[str, dict[str, Any]]]:
        # Serialize cache publication, not writes or the remote CAS. Every
        # call still observes the live ref before and after authenticated replay.
        with self._replay_lock:
            return self._read()

    def _read(self):
        head = self.head()
        cursor = head
        events = []
        seen = set()
        cached = self._verified_prefix if self._incremental else None
        if cached is None:
            anchor, prior_state, prior_operations = self.genesis, {}, {}
        else:
            # Verified prefix is instance-local and never caller-provided.
            anchor, prior_state, prior_operations = cached
        while cursor != anchor:
            _require(cursor != self.genesis and cursor not in seen
                     and len(prior_operations) + len(events) < MAX_EVENTS,
                     "ledger history is cyclic, diverges from verified prefix or exceeds its bound")
            seen.add(cursor)
            commit = self.api.request(f"{self.prefix}/git/commits/{cursor}")
            parents = commit.get("parents")
            tree_sha = (commit.get("tree") or {}).get("sha")
            _require(commit.get("sha") == cursor and type(parents) is list and len(parents) == 1
                     and type(parents[0]) is dict and _sha(parents[0].get("sha")) and _sha(tree_sha),
                     "ledger commit is malformed")
            tree = self.api.request(f"{self.prefix}/git/trees/{tree_sha}")
            rows = tree.get("tree")
            _require(tree.get("sha") == tree_sha and tree.get("truncated") is False
                     and type(rows) is list and len(rows) == 1 and type(rows[0]) is dict
                     and rows[0].get("path") == "event.json"
                     and rows[0].get("mode") == "100644" and rows[0].get("type") == "blob"
                     and _sha(rows[0].get("sha")), "ledger tree is malformed")
            blob = self.api.request(f"{self.prefix}/git/blobs/{rows[0]['sha']}")
            _require(blob.get("sha") == rows[0]["sha"] and blob.get("encoding") == "base64"
                     and type(blob.get("content")) is str and type(blob.get("size")) is int
                     and 0 < blob["size"] <= MAX_EVENT_BYTES, "ledger blob is malformed")
            try:
                raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
            except (ValueError, binascii.Error) as exc:
                raise Blocked("ledger blob encoding is invalid") from exc
            _require(len(raw) == blob["size"] and _blob_sha(raw) == blob["sha"],
                     "ledger blob content differs")
            parent = parents[0]["sha"]
            events.append(self.decode_event(raw, parent))
            cursor = parent
        if cached is None:
            _require(self.minimum_head in seen | {self.genesis},
                     "ledger is older than or diverges from pinned history floor")
        # Apply only the newly authenticated suffix. Never let callers mutate
        # cached events or state, including nested reservation objects.
        state = copy.deepcopy(prior_state)
        operations = copy.deepcopy(prior_operations)
        for event in reversed(events):
            operation = event.get("operation")
            _require(type(operation) is str and operation not in operations,
                     "duplicate ledger operation")
            apply_event(state, event)
            operations[operation] = event
        _require(self.head() == head, "ledger ref changed during replay")
        if self._incremental:
            self._verified_prefix = (head, copy.deepcopy(state), copy.deepcopy(operations))
        return head, state, operations

    def append(self, event: dict[str, Any], *, require_new: bool = False,
               expected_head: str | None = None) -> str:
        head, state, operations = self.read()
        _require(expected_head is None or head == expected_head, "ledger changed before append")
        _require(type(event) is dict, "ledger event must be an object")
        operation = event.get("operation")
        _require(type(operation) is str and OPERATION.fullmatch(operation) is not None,
                 "invalid ledger operation ID")
        if operation in operations:
            _require(not require_new, "integration reservation already exists")
            _require(operations[operation] == event, "ledger operation ID was reused")
            return head
        _require(len(operations) < MAX_EVENTS, "ledger history exceeds its bound")
        apply_event(state, event)
        raw = self.encode_event(event, head)
        _require(len(raw) <= MAX_EVENT_BYTES, "ledger event exceeds its bound")
        blob = self.api.request(f"{self.prefix}/git/blobs", method="POST",
                                data={"content": base64.b64encode(raw).decode(), "encoding": "base64"})
        _require(blob.get("sha") == _blob_sha(raw), "created ledger blob differs")
        tree = self.api.request(f"{self.prefix}/git/trees", method="POST", data={
            "tree": [{"path": "event.json", "mode": "100644", "type": "blob", "sha": blob["sha"]}],
        })
        _require(_sha(tree.get("sha")), "created ledger tree is malformed")
        commit = self.api.request(f"{self.prefix}/git/commits", method="POST", data={
            "message": "Append decision ledger event", "tree": tree["sha"], "parents": [head],
        })
        new_head = commit.get("sha")
        _require(_sha(new_head) and new_head != head, "created ledger commit is malformed")
        try:
            response = self.api.request(f"{self.prefix}/git/refs/heads/{REF}", method="PATCH",
                                        data={"sha": new_head, "force": False})
        except (ValueError, OSError, subprocess.SubprocessError):
            # A reserve is an irreversible send fence: uncertain acknowledgement
            # never gives this process permission to send, even if it was committed.
            if require_new:
                raise Blocked("reservation write outcome uncertain; no integration send") from None
            response = None
        if require_new:
            _require(isinstance(response, dict) and (response.get("object") or {}).get("sha") == new_head,
                     "reservation acknowledgement differs")
        observed_head, _, observed = self.read()
        if require_new:
            _require(observed_head == new_head, "reservation changed before exact readback")
        _require(observed.get(operation) == event, "ledger write conflicted or has uncertain outcome")
        return observed_head
