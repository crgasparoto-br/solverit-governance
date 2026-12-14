"""Administrative evidence collection independent from the product validator."""

from __future__ import annotations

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
    if not isinstance(policy["required_checks"], list) or not policy["required_checks"]:
        raise EvidenceBlocked("evidence policy has no required checks")
    if not all(isinstance(item, str) and item for item in policy["required_checks"]):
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
    if len(matches) != 1 or not matches[0].isdigit() or int(matches[0]) < 1:
        raise EvidenceBlocked("exactly one linked issue is required")
    return int(matches[0])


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
    if base_commit.get("sha") != base_sha or head_commit.get("sha") != head_sha:
        raise EvidenceBlocked("commit object readback is not exact")
    base_tree = _sha((base_commit.get("tree") or {}).get("sha"), "base tree is invalid")
    head_tree = _sha((head_commit.get("tree") or {}).get("sha"), "HEAD tree is invalid")
    issue_number = linked_issue(pr, policy["issue_reference_pattern"])
    issue = api.request(f"/repos/{repository}/issues/{issue_number}")
    if issue.get("number") != issue_number or issue.get("state") != "open":
        raise EvidenceBlocked("linked issue is not authenticated")
    files = api.pages(f"/repos/{repository}/pulls/{pull_number}/files")
    if not files or len(files) > policy["max_changed_files"] or len(files) != pr.get("changed_files"):
        raise EvidenceBlocked("changed-file inventory is incomplete")
    normalized = []
    for row in files:
        filename = row.get("filename")
        blob_sha = row.get("sha")
        if not isinstance(filename, str) or not filename or not isinstance(blob_sha, str) or not SHA_RE.fullmatch(blob_sha):
            raise EvidenceBlocked("changed-file inventory contains an unauthenticated object")
        normalized.append({"filename": filename, "status": row.get("status"), "sha": blob_sha, "changes": row.get("changes")})
    identity = {
        "repository": repository, "pull_request": pull_number, "issue": issue_number,
        "base_ref": policy["base_ref"], "base_sha": base_sha, "head_sha": head_sha,
        "merge_preview_sha": preview_sha, "base_tree_sha": base_tree, "head_tree_sha": head_tree,
        "issue_sha256": digest({"number": issue_number, "title": issue.get("title"), "body": issue.get("body")}),
        "inventory_sha256": digest(sorted(normalized, key=lambda row: row["filename"])),
    }
    return identity, issue, normalized


class IndependentCollector:
    """Collects only API-authenticated facts and fixed administrative checks."""

    def __init__(self, api: Api, policy: dict[str, Any]):
        self.api = api
        self.policy = policy

    def collect(self, pull_number: int, *, controller_sha: str, run_id: str, run_attempt: int) -> dict[str, Any]:
        if not SHA_RE.fullmatch(controller_sha) or not str(run_id).isdigit() or run_attempt < 1:
            raise EvidenceBlocked("controller run identity is invalid")
        identity, issue, files = authenticated_target(self.api, self.policy, pull_number)
        checks = self.api.pages(
            f"/repos/{self.policy['repository']}/commits/{identity['head_sha']}/check-runs?filter=all",
            field="check_runs",
        )
        selected = []
        for name in self.policy["required_checks"]:
            rows = [row for row in checks if row.get("name") == name and row.get("head_sha") == identity["head_sha"]]
            if len(rows) != 1 or rows[0].get("status") != "completed" or rows[0].get("conclusion") != "success":
                raise EvidenceBlocked(f"required administrative check is not green: {name}")
            selected.append({"id": rows[0].get("id"), "name": name, "run_id": rows[0].get("details_url")})
        packet = {
            "schema_version": 1,
            "policy_version": self.policy["version"],
            "controller_sha": controller_sha,
            "run_id": str(run_id),
            "run_attempt": run_attempt,
            "identity": identity,
            "issue": {"number": issue["number"], "title": issue.get("title"), "body": issue.get("body")},
            "checks": selected,
            "files": files,
            "candidate_commands": self.policy["candidate_commands"],
            "execution": self.policy["execution"],
            "disposition": "EVIDENCE_ONLY",
        }
        packet.update({
            "artifact_digest": digest(files),
            "technical_check_ids": sorted(row["id"] for row in selected),
            "technical_evidence_origin": {
                "run_id": str(run_id), "attempt": run_attempt,
                "policy_version": self.policy["version"],
            },
            "merge_preview_reconciliation": {
                "certified_sha": identity["merge_preview_sha"],
                "current_sha": identity["merge_preview_sha"],
            },
            "sources": {row["filename"]: row["sha"] for row in files},
            "diffs": {},
            "passed_tests": list(self.policy["required_checks"]),
            "canonical_issue": {
                "number": issue["number"], "title": issue.get("title"), "body": issue.get("body")
            },
        })
        packet["evidence_sha256"] = digest(packet)
        return packet

    def revalidate(self, packet: dict[str, Any]) -> None:
        identity, _issue, _files = authenticated_target(
            self.api, self.policy, packet["identity"]["pull_request"]
        )
        if identity != packet.get("identity"):
            raise EvidenceBlocked("target identity changed")
        fresh = self.collect(
            identity["pull_request"],
            controller_sha=packet["controller_sha"],
            run_id=packet["run_id"],
            run_attempt=packet["run_attempt"],
        )
        expected = dict(packet)
        expected.pop("evidence_sha256", None)
        actual = dict(fresh)
        actual.pop("evidence_sha256", None)
        if actual != expected:
            raise EvidenceBlocked("evidence changed during revalidation")


class DecisionStore:
    """Durable fail-closed decision state with explicit revocation."""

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
