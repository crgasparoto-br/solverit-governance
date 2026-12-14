"""Inactive Git-ref decision ledger; callers must authenticate and validate decisions."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import subprocess
from typing import Any

from .controller import Blocked, canonical, strict_json
from .m2_transport import ADMIN

REF = "solverit-decision-ledger"
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
OPERATION = re.compile(r"[0-9a-f]{32}\Z")
MAX_EVENTS = 10000
MAX_EVENT_BYTES = 4096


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
    fields = extra if kind == "decision" else ({"review_sha256"} if version == 2 and kind == "observe" else set())
    _require(set(event) == common | fields, "invalid ledger event fields")
    _require(type(event["version"]) is int and event["version"] in {1, 2}
             and type(event["operation"]) is str and OPERATION.fullmatch(event["operation"]) is not None
             and type(kind) is str and kind in {"decision", "observe", "revoke"}
             and type(event["pull_request"]) is int and event["pull_request"] > 0
             and type(event["comment_id"]) is int and event["comment_id"] > 0,
             "invalid ledger event")
    _require(all(_digest(event[name]) for name in fields), "invalid event digest")
    number, comment = event["pull_request"], event["comment_id"]
    current = state.setdefault(number, {"watermark": 0, "status": "empty", "decision": None})
    _require(comment >= current["watermark"], "review watermark cannot decrease")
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


class GitDecisionLedger:
    """Append-only Git ledger. A successful replay does not imply a current decision."""

    def __init__(self, api: Any, *, genesis: str, minimum_head: str | None = None):
        _require(_sha(genesis), "pinned ledger genesis is required")
        _require(minimum_head is None or _sha(minimum_head), "invalid pinned history floor")
        self.minimum_head = minimum_head or genesis
        self.api = api
        self.genesis = genesis
        self.prefix = f"/repos/{ADMIN}"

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
        head = self.head()
        cursor = head
        events = []
        seen = set()
        while cursor != self.genesis:
            _require(cursor not in seen and len(events) < MAX_EVENTS,
                     "ledger history is cyclic or exceeds its bound")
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
        _require(self.minimum_head in seen | {self.genesis}, "ledger is older than or diverges from pinned history floor")
        state: dict[int, dict[str, Any]] = {}
        operations: dict[str, dict[str, Any]] = {}
        for event in reversed(events):
            operation = event.get("operation")
            _require(type(operation) is str and operation not in operations,
                     "duplicate ledger operation")
            apply_event(state, event)
            operations[operation] = event
        _require(self.head() == head, "ledger ref changed during replay")
        return head, state, operations

    def append(self, event: dict[str, Any]) -> str:
        head, state, operations = self.read()
        _require(type(event) is dict, "ledger event must be an object")
        operation = event.get("operation")
        _require(type(operation) is str and OPERATION.fullmatch(operation) is not None,
                 "invalid ledger operation ID")
        if operation in operations:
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
            self.api.request(f"{self.prefix}/git/refs/heads/{REF}", method="PATCH",
                             data={"sha": new_head, "force": False})
        except (ValueError, OSError, subprocess.SubprocessError):
            # Do not retry an uncertain write. Re-read the authenticated history once.
            pass
        observed_head, _, observed = self.read()
        _require(observed.get(operation) == event, "ledger write conflicted or has uncertain outcome")
        return observed_head
