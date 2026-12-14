"""Administrative evidence collection independent from the product validator."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Protocol


class EvidenceBlocked(ValueError):
    """Raised when an evidence invariant cannot be authenticated."""


SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def load_policy(path: Path) -> dict[str, Any]:
    policy = json.loads(path.read_text(encoding="utf-8"))
    if type(policy) is not dict:
        raise EvidenceBlocked("evidence policy must be an object")
    required = {
        "schema_version", "version", "repository", "base_ref",
        "issue_reference_pattern", "required_checks", "candidate_commands",
        "max_changed_files", "max_source_bytes", "execution",
    }
    if set(policy) != required or policy["schema_version"] != 1:
        raise EvidenceBlocked("evidence policy schema is invalid")
    if not isinstance(policy["version"], str) or not policy["version"]:
        raise EvidenceBlocked("evidence policy version is missing")
    if not isinstance(policy["required_checks"], list) or not all(
        isinstance(item, str) and item for item in policy["required_checks"]
    ):
        raise EvidenceBlocked("evidence policy check names are invalid")
    if not isinstance(policy["candidate_commands"], list) or not policy["candidate_commands"]:
        raise EvidenceBlocked("evidence policy has no fixed test command")
    execution = policy["execution"]
    if execution != {"network": False, "credentials": False, "approval_token": False}:
        raise EvidenceBlocked("candidate execution is not isolated from authority credentials")
    if type(policy["max_changed_files"]) is not int or policy["max_changed_files"] < 1:
        raise EvidenceBlocked("changed-file limit is invalid")
    if type(policy["max_source_bytes"]) is not int or policy["max_source_bytes"] < 1:
        raise EvidenceBlocked("source-byte limit is invalid")
    return policy


class Api(Protocol):
    def request(self, path: str, *, method: str = "GET", data: dict[str, Any] | None = None) -> Any:
        ...

    def pages(self, path: str, *, field: str | None = None) -> list[dict[str, Any]]:
        ...


def _sha(value: Any, message: str) -> str:
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise EvidenceBlocked(message)
    return value


def linked_issue(pr: dict[str, Any], pattern: str) -> int:
    body = pr.get("body") or ""
    if not isinstance(body, str):
        raise EvidenceBlocked("pull request body is invalid")
    matches = re.findall(pattern, body, re.IGNORECASE)
    if not matches or not all(isinstance(item, str) and item.isascii() and item.isdigit() for item in matches):
        raise EvidenceBlocked("exactly one linked issue is required")
    numbers = {int(item) for item in matches}
    if len(numbers) != 1 or 0 in numbers:
        raise EvidenceBlocked("exactly one linked issue is required")
    return numbers.pop()


def _tree_blobs(api: Api, repository: str, tree_sha: str) -> dict[str, dict[str, Any]]:
    tree = api.request(f"/repos/{repository}/git/trees/{tree_sha}?recursive=1")
    if tree.get("sha") != tree_sha or tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        raise EvidenceBlocked("Git tree is incomplete or does not match")
    blobs: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for row in tree["tree"]:
        if type(row) is not dict:
            raise EvidenceBlocked("Git tree entry is invalid")
        path = row.get("path")
        if (
            not isinstance(path, str) or not path or path.startswith("/")
            or "\x00" in path or any(part in {"", ".", ".."} for part in path.split("/"))
            or path in seen
        ):
            raise EvidenceBlocked("Git tree path is invalid or duplicated")
        seen.add(path)
        if row.get("type") == "blob":
            _sha(row.get("sha"), "Git tree blob SHA is invalid")
            size = row.get("size")
            if type(size) is not int or size < 0:
                raise EvidenceBlocked("Git tree blob size is invalid")
            blobs[path] = row
        elif row.get("type") not in {"tree", "commit"}:
            raise EvidenceBlocked("Git tree entry type is invalid")
    return blobs


def _authenticate_blob(api: Api, repository: str, entry: dict[str, Any]) -> int:
    blob_sha = entry["sha"]
    blob = api.request(f"/repos/{repository}/git/blobs/{blob_sha}")
    if (
        blob.get("sha") != blob_sha or blob.get("encoding") != "base64"
        or type(blob.get("size")) is not int or blob["size"] != entry["size"]
        or not isinstance(blob.get("content"), str)
    ):
        raise EvidenceBlocked("Git blob metadata differs from tree")
    try:
        raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise EvidenceBlocked("Git blob encoding is invalid") from exc
    object_sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if len(raw) != entry["size"] or object_sha != blob_sha:
        raise EvidenceBlocked("Git blob content does not match its object SHA")
    return len(raw)


def authenticated_target(api: Api, policy: dict[str, Any], pull_number: int) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    repository = policy["repository"]
    pr = api.request(f"/repos/{repository}/pulls/{pull_number}")
    base = pr.get("base") or {}
    head = pr.get("head") or {}
    if (
        pr.get("number") != pull_number or pr.get("state") != "open" or pr.get("draft") is True
        or base.get("ref") != policy["base_ref"]
        or (base.get("repo") or {}).get("full_name") != repository
        or (head.get("repo") or {}).get("full_name") != repository
    ):
        raise EvidenceBlocked("pull request target is not eligible")
    base_sha = _sha(base.get("sha"), "base SHA is invalid")
    head_sha = _sha(head.get("sha"), "HEAD SHA is invalid")
    preview_sha = _sha(pr.get("merge_commit_sha"), "merge preview SHA is invalid")
    base_commit = api.request(f"/repos/{repository}/git/commits/{base_sha}")
    head_commit = api.request(f"/repos/{repository}/git/commits/{head_sha}")
    preview_commit = api.request(f"/repos/{repository}/git/commits/{preview_sha}")
    parents = preview_commit.get("parents")
    if (
        base_commit.get("sha") != base_sha or head_commit.get("sha") != head_sha
        or preview_commit.get("sha") != preview_sha or not isinstance(parents, list)
        or len(parents) != 2 or not all(type(parent) is dict for parent in parents)
        or [parent.get("sha") for parent in parents] != [base_sha, head_sha]
    ):
        raise EvidenceBlocked("commit object readback or preview parents are not exact")
    base_tree = _sha((base_commit.get("tree") or {}).get("sha"), "base tree is invalid")
    head_tree = _sha((head_commit.get("tree") or {}).get("sha"), "HEAD tree is invalid")
    preview_tree = _sha((preview_commit.get("tree") or {}).get("sha"), "preview tree is invalid")
    issue_number = linked_issue(pr, policy["issue_reference_pattern"])
    issue = api.request(f"/repos/{repository}/issues/{issue_number}")
    if issue.get("number") != issue_number or issue.get("state") != "open":
        raise EvidenceBlocked("linked issue is not authenticated")
    files = api.pages(f"/repos/{repository}/pulls/{pull_number}/files")
    if not files or len(files) > policy["max_changed_files"] or len(files) != pr.get("changed_files"):
        raise EvidenceBlocked("changed-file inventory is incomplete")
    base_blobs = _tree_blobs(api, repository, base_tree)
    head_blobs = _tree_blobs(api, repository, head_tree)
    _tree_blobs(api, repository, preview_tree)
    normalized = []
    seen_paths: set[str] = set()
    authenticated: set[str] = set()
    source_bytes = 0
    for row in files:
        filename = row.get("filename")
        blob_sha = row.get("sha")
        status = row.get("status")
        previous = row.get("previous_filename") if status == "renamed" else filename
        changes = row.get("changes")
        if (
            not isinstance(filename, str) or not filename or filename in seen_paths
            or status not in {"added", "removed", "modified", "renamed", "copied", "changed"}
            or not isinstance(previous, str) or not previous
            or not isinstance(blob_sha, str) or not SHA_RE.fullmatch(blob_sha)
            or type(changes) is not int or changes < 0
        ):
            raise EvidenceBlocked("changed-file inventory contains an unauthenticated object")
        seen_paths.add(filename)
        base_entry = base_blobs.get(previous)
        head_entry = head_blobs.get(filename)
        expected = base_entry if status == "removed" else head_entry
        if (
            expected is None or expected["sha"] != blob_sha
            or (status == "added" and base_entry is not None)
            or (status == "removed" and head_entry is not None)
            or (status in {"modified", "changed", "renamed"} and base_entry is None)
        ):
            raise EvidenceBlocked("changed-file inventory differs from Git trees")
        for entry in (base_entry, head_entry):
            if entry is not None and entry["sha"] not in authenticated:
                source_bytes += entry["size"]
                if source_bytes > policy["max_source_bytes"]:
                    raise EvidenceBlocked("changed source exceeds the administrative byte limit")
                _authenticate_blob(api, repository, entry)
                authenticated.add(entry["sha"])
        normalized.append({
            "filename": filename, "status": status, "sha": blob_sha,
            "changes": changes, "previous_filename": previous,
        })
    identity = {
        "repository": repository, "pull_request": pull_number, "issue": issue_number,
        "base_ref": policy["base_ref"], "base_sha": base_sha, "head_sha": head_sha,
        "merge_preview_sha": preview_sha, "tree_sha": preview_tree,
        "base_tree_sha": base_tree, "head_tree_sha": head_tree,
        "issue_sha256": digest({"number": issue_number, "title": issue.get("title"), "body": issue.get("body")}),
        "inventory_sha256": digest(sorted(normalized, key=lambda row: row["filename"])),
    }
    return identity, issue, normalized


class IndependentCollector:
    """Reserved for authenticated candidate evidence; currently fail-closed."""

    def __init__(self, api: Api, policy: dict[str, Any]):
        self.api = api
        self.policy = policy

    def collect(self, pull_number: int, *, controller_sha: str, run_id: str, run_attempt: int) -> dict[str, Any]:
        raise EvidenceBlocked("authenticated candidate test evidence is not implemented")

    def revalidate(self, packet: dict[str, Any]) -> None:
        raise EvidenceBlocked("authenticated candidate test evidence is not implemented")


class DecisionStore:
    """Local experimental state; not a durable or concurrent authority backend."""

    def __init__(self, path: Path):
        self.path = path

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"decisions": {}}
        value = json.loads(self.path.read_text(encoding="utf-8"))
        if type(value) is not dict or type(value.get("decisions")) is not dict:
            raise EvidenceBlocked("decision state is malformed")
        return value

    def record(self, key: str, identity: dict[str, Any], policy_sha256: str, evidence_sha256: str, run_id: str) -> None:
        if not DIGEST_RE.fullmatch(policy_sha256) or not DIGEST_RE.fullmatch(evidence_sha256):
            raise EvidenceBlocked("decision digests are invalid")
        state = self._read()
        state["decisions"][key] = {
            "state": "approved", "identity": identity, "policy_sha256": policy_sha256,
            "evidence_sha256": evidence_sha256, "run_id": str(run_id),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".decision-", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(state, handle, sort_keys=True, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def revoke(self, key: str, reason: str) -> None:
        state = self._read()
        if key in state["decisions"]:
            state["decisions"][key].update({"state": "revoked", "reason": reason})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")

    def usable(self, key: str, identity: dict[str, Any], policy_sha256: str, evidence_sha256: str, *, authority_available: bool) -> bool:
        if not authority_available:
            return False
        decision = self._read()["decisions"].get(key)
        return bool(
            decision and decision.get("state") == "approved"
            and decision.get("identity") == identity
            and decision.get("policy_sha256") == policy_sha256
            and decision.get("evidence_sha256") == evidence_sha256
        )
