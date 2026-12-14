#!/usr/bin/env python3
"""Fail-closed, exact-SHA operator-review controller for GitHub Actions."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CHECK_NAME = "SolverIT Independent Approval (exact SHA)"
UPDATE_CHECK_NAME = "SolverIT Controller Update Authorization (exact SHA)"
UPDATE_REVIEW_PREFIX = "SOLVERIT_CONTROLLER_UPDATE_REVIEW_V1\n"
UPDATE_ASSURANCE = "operator-attested-controller-update-review"
UPDATE_ACKNOWLEDGEMENT = "single-operator-review-context-declared-not-cryptographically-proven"
UPDATE_REPOSITORY = "crgasparoto-br/solverit-governance"
LEGACY_CHECK_NAME = "Verify session review (exact SHA)"
LEGACY_CHECK_APP_ID = 15368
REPOSITORY = "crgasparoto-br/solverskills"
BASE_REF = "main"
OPERATOR_POLICY = "policy/session-review-policy.json"
POLICY_FILE = "policy/controller.json"
EVIDENCE_POLICY = "policy/evidence-policy.json"
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
REVIEW_PREFIX = "SOLVERIT_SESSION_REVIEW_V1\n"
MAX_OPEN_PRS = 20
MAX_UPDATE_FILES = 2500
MAX_PAGE_COUNT = 25
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
RESUMPTION_CONDITION = (
    "Correct the reported cause on the protected administrative branch, then perform one authorized "
    "workflow_dispatch for this exact PR; do not rerun unchanged inputs."
)


class Blocked(ValueError):
    """A validation failure that must withhold the approval check."""


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw: bytes, *, limit: int = 1024 * 1024) -> dict[str, Any]:
    if len(raw) > limit:
        raise Blocked("bounded JSON input exceeded")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise Blocked("duplicate JSON key")
            value[key] = item
        return value

    result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if type(result) is not dict:
        raise Blocked("JSON object required")
    return result


def load_policy(path: Path) -> dict[str, Any]:
    policy = strict_json(path.read_bytes())
    expected = {
        "schema_version", "version", "enabled", "repository", "base_ref", "check_name", "app_id",
        "operator_policy_path", "operator_policy_sha256", "evidence_policy_path",
        "evidence_policy_sha256", "reconciliation",
        "assurance", "acknowledgement",
    }
    if set(policy) != expected:
        raise Blocked("controller policy fields differ from schema")
    if type(policy["schema_version"]) is not int or policy["schema_version"] != 1:
        raise Blocked("unsupported controller policy schema")
    if type(policy["enabled"]) is not bool:
        raise Blocked("controller enabled flag must be boolean")
    if policy["repository"] != REPOSITORY or policy["base_ref"] != BASE_REF:
        raise Blocked("controller policy target differs")
    if policy["check_name"] != CHECK_NAME:
        raise Blocked("required check name differs")
    app_id = policy["app_id"]
    if policy["enabled"] and (type(app_id) is not int or app_id <= 0):
        raise Blocked("enabled controller requires an App ID")
    if app_id is not None and (type(app_id) is not int or app_id <= 0):
        raise Blocked("invalid App ID")
    if policy["operator_policy_path"] != OPERATOR_POLICY or not DIGEST_RE.fullmatch(
        str(policy["operator_policy_sha256"])
    ):
        raise Blocked("operator policy pin is invalid")
    if policy["evidence_policy_path"] != EVIDENCE_POLICY or not DIGEST_RE.fullmatch(
        str(policy["evidence_policy_sha256"])
    ):
        raise Blocked("independent evidence policy pin is invalid")
    reconciliation = policy["reconciliation"]
    if (
        type(reconciliation) is not dict
        or set(reconciliation) != {
            "schedule", "maximum_open_pull_requests", "manual_reconciliation_required_before_integration"
        }
        or reconciliation["schedule"] != "17 */6 * * *"
        or type(reconciliation["maximum_open_pull_requests"]) is not int
        or not 1 <= reconciliation["maximum_open_pull_requests"] <= MAX_OPEN_PRS
        or reconciliation["manual_reconciliation_required_before_integration"] is not True
    ):
        raise Blocked("reconciliation policy is invalid")
    if (
        policy["assurance"] != "operator-attested-session-review"
        or policy["acknowledgement"] != "separate-context-declared-not-cryptographically-proven"
    ):
        raise Blocked("controller may not upgrade the operator assurance claim")
    return policy


def validate_run_context(
    *, event_name: str, ref: str, actor_id: str, operator_id: int = 255721831
) -> None:
    if ref != "refs/heads/main":
        raise Blocked("credentialed workflow must run from protected main")
    if event_name == "schedule":
        return
    if event_name != "workflow_dispatch" or actor_id != str(operator_id):
        raise Blocked("only the authorized operator may dispatch evaluation")


def activation_allowed(policy: dict[str, Any], enabled_setting: str, configured_app_id: str) -> bool:
    return (
        enabled_setting == "true"
        and policy.get("enabled") is True
        and configured_app_id.isdigit()
        and int(configured_app_id) == policy.get("app_id")
    )


def require_product_authority_ready() -> None:
    raise Blocked(
        "product approval disabled: authenticated isolated evidence, durable decisions "
        "and an enforced integration barrier are not implemented"
    )


def validate_update_activation(
    *, enabled_setting: str, configured_app_id: str, event_name: str,
    explicitly_authorized: str, pull_number: int,
) -> None:
    if enabled_setting != "true":
        raise Blocked("controller updates are inactive")
    if event_name != "workflow_dispatch" or explicitly_authorized != "true":
        raise Blocked("controller update requires an explicit authorized workflow_dispatch")
    if type(pull_number) is not int or pull_number < 1:
        raise Blocked("controller-update PR number must be positive")
    if not configured_app_id.isascii() or not configured_app_id.isdigit() or int(configured_app_id) < 1:
        raise Blocked("controller-update GitHub App ID is missing or invalid")


def select_pull_numbers(open_prs: list[dict[str, Any]], limit: int) -> list[int]:
    if type(limit) is not int or not 1 <= limit <= MAX_OPEN_PRS or len(open_prs) > limit:
        raise Blocked("open pull request count exceeds the reconciliation limit")
    numbers = [row.get("number") for row in open_prs]
    if (
        any(type(number) is not int or number < 1 for number in numbers)
        or len(set(numbers)) != len(numbers)
    ):
        raise Blocked("open pull request inventory contains an invalid or duplicate number")
    return numbers


def validate_candidate(
    pr: dict[str, Any],
    issue_number: int,
    expected_repo: str,
    *,
    expected_pull_number: int | None = None,
) -> dict[str, Any]:
    if pr.get("state") != "open" or pr.get("draft") is True:
        raise Blocked("pull request is not open and ready")
    base = pr.get("base") or {}
    head = pr.get("head") or {}
    if base.get("ref") != BASE_REF or (base.get("repo") or {}).get("full_name") != expected_repo:
        raise Blocked("pull request base repository/ref differs")
    if (head.get("repo") or {}).get("full_name") != expected_repo:
        raise Blocked("foreign or missing pull request head repository")
    base_sha = base.get("sha")
    head_sha = head.get("sha")
    preview_sha = pr.get("merge_commit_sha")
    if not all(isinstance(value, str) and SHA_RE.fullmatch(value) for value in (base_sha, head_sha, preview_sha)):
        raise Blocked("base, HEAD and merge preview SHAs must be exact")
    if type(pr.get("number")) is not int or pr["number"] < 1:
        raise Blocked("invalid pull request number")
    if expected_pull_number is not None and pr["number"] != expected_pull_number:
        raise Blocked("GitHub returned a different pull request than requested")
    if type(issue_number) is not int or issue_number < 1:
        raise Blocked("invalid linked issue number")
    return {
        "repository": expected_repo,
        "pull_request": pr["number"],
        "issue": issue_number,
        "base_ref": BASE_REF,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "merge_preview_sha": preview_sha,
    }


def evidence_digest(packet: dict[str, Any]) -> str:
    required = {
        "identity", "artifact_digest", "technical_check_ids", "technical_evidence_origin",
        "passed_tests", "merge_preview_reconciliation",
    }
    if not required.issubset(packet):
        raise Blocked("trusted evidence packet is incomplete")
    return sha256(canonical({
        "identity": packet["identity"],
        "artifact_digest": packet["artifact_digest"],
        "technical_check_ids": packet["technical_check_ids"],
        "technical_evidence_origin": packet["technical_evidence_origin"],
        "passed_tests": packet["passed_tests"],
        "merge_preview_reconciliation": packet["merge_preview_reconciliation"],
    }))


def validate_packet_preview(
    initial_identity: dict[str, Any],
    packet: dict[str, Any],
    reconcile_target: Any,
) -> dict[str, Any]:
    packet_identity = packet.get("identity")
    if type(packet_identity) is not dict or any(
        packet_identity.get(key) != value
        for key, value in initial_identity.items()
        if key != "merge_preview_sha"
    ):
        raise Blocked("trusted evidence packet does not match the preflight identity")
    preview_reconciliation = packet.get("merge_preview_reconciliation")
    if (
        type(preview_reconciliation) is not dict
        or preview_reconciliation.get("certified_sha") != packet_identity.get("merge_preview_sha")
    ):
        raise Blocked("certified preview does not match the reviewed identity")
    proof = reconcile_target(packet, initial_identity)
    if type(proof) is not dict or proof.get("current_sha") != initial_identity.get("merge_preview_sha"):
        raise Blocked("trusted evidence packet has no authenticated preview reconciliation")
    return proof


def validate_operator_comment(
    comment: dict[str, Any],
    *,
    identity: dict[str, Any],
    controller_policy: dict[str, Any],
    operator_policy: dict[str, Any],
    watermark: int,
) -> dict[str, Any]:
    user = comment.get("user") or {}
    operators = operator_policy.get("operators")
    if not isinstance(operators, list) or not any(
        type(user.get("id")) is int
        and user.get("id") == operator.get("id")
        and str(user.get("login", "")).casefold() == str(operator.get("login", "")).casefold()
        for operator in operators
        if type(operator) is dict
    ):
        raise Blocked("review author is not an authorized operator")
    if user.get("type") != "User" or type(comment.get("id")) is not int or comment["id"] <= watermark:
        raise Blocked("review author or comment watermark is invalid")
    if (
        not isinstance(comment.get("created_at"), str) or not comment["created_at"]
        or comment.get("created_at") != comment.get("updated_at")
    ):
        raise Blocked("edited review is revoked")
    body = comment.get("body")
    if not isinstance(body, str) or not body.startswith(REVIEW_PREFIX):
        raise Blocked("operator attestation marker is missing")
    report = strict_json(body[len(REVIEW_PREFIX):].encode("utf-8"), limit=60_000)
    expected_fields = {
        "schema_version", "identity", "assurance", "acknowledgement", "sessions",
        "conclusion", "blocking_findings", "limitations", "requirements",
    }
    if set(report) not in (expected_fields, expected_fields | {"workflow_change"}):
        raise Blocked("operator attestation fields differ from schema")
    if (
        type(report.get("schema_version")) is not int
        or report["schema_version"] != 1
        or report.get("identity") != identity
        or report.get("assurance") != controller_policy.get("assurance")
        or report.get("acknowledgement") != controller_policy.get("acknowledgement")
        or report.get("conclusion") != "approved"
        or report.get("blocking_findings") != []
        or report.get("limitations") != []
    ):
        raise Blocked("operator attestation is not a favorable exact-identity opinion")
    sessions = report.get("sessions")
    if (
        type(sessions) is not dict
        or set(sessions) != {"implementation", "audit", "separate_context_attested"}
        or sessions.get("separate_context_attested") is not True
        or not isinstance(sessions.get("audit"), str)
        or not 8 <= len(sessions["audit"]) <= 300
        or sessions["audit"].strip() != sessions["audit"]
    ):
        raise Blocked("separate audit context was not explicitly attested")
    implementation = sessions.get("implementation")
    if isinstance(implementation, str) and (
        not 8 <= len(implementation) <= 300
        or implementation.strip() != implementation
        or implementation == sessions["audit"]
    ):
        raise Blocked("implementation and audit contexts are not distinct")
    if not isinstance(implementation, (str, dict)) or not isinstance(report.get("requirements"), list):
        raise Blocked("operator evidence or requirement review is malformed")
    return report


def approval_external_id(
    *,
    identity: dict[str, Any],
    policy_sha: str,
    controller_sha: str,
    run_id: str,
    run_attempt: int,
    check_name: str = CHECK_NAME,
) -> str:
    if (
        not DIGEST_RE.fullmatch(policy_sha)
        or not SHA_RE.fullmatch(controller_sha)
        or not isinstance(run_id, str)
        or not run_id.isdigit()
        or type(run_attempt) is not int
        or run_attempt < 1
        or check_name not in {CHECK_NAME, UPDATE_CHECK_NAME}
    ):
        raise Blocked("invalid controller run identity")
    return sha256(canonical({
        "check_name": check_name,
        "identity": identity,
        "policy_sha256": policy_sha,
        "controller_sha": controller_sha,
        "run_id": run_id,
        "run_attempt": run_attempt,
    }))


def check_origin_matches(
    check: dict[str, Any],
    *,
    app_id: int,
    head_sha: str,
    external_id: str,
    check_name: str = CHECK_NAME,
) -> bool:
    return (
        check.get("name") == check_name
        and (check.get("app") or {}).get("id") == app_id
        and check.get("head_sha") == head_sha
        and check.get("external_id") == external_id
    )


def prior_review_watermark(checks: list[dict[str, Any]], *, app_id: int, head_sha: str) -> int:
    watermark = 0
    for check in checks:
        check_name = check.get("name")
        check_app_id = (check.get("app") or {}).get("id")
        trusted_source = (
            (check_name == CHECK_NAME and check_app_id == app_id)
            or (check_name == LEGACY_CHECK_NAME and check_app_id == LEGACY_CHECK_APP_ID)
        )
        if not trusted_source or check.get("head_sha") != head_sha:
            continue
        output = check.get("output") or {}
        receipt = strict_json(str(output.get("text") or "{}").encode("utf-8"))
        for key in ("review_comment_id", "minimum_comment_id"):
            value = receipt.get(key, 0)
            if type(value) is not int or value < 0:
                raise Blocked("invalid prior approval watermark")
            watermark = max(watermark, value)
    return watermark


def controller_update_watermark(
    checks: list[dict[str, Any]], *, app_id: int, head_sha: str
) -> int:
    watermark = 0
    for check in checks:
        if (
            check.get("name") != UPDATE_CHECK_NAME
            or (check.get("app") or {}).get("id") != app_id
            or check.get("head_sha") != head_sha
        ):
            continue
        receipt = strict_json(str((check.get("output") or {}).get("text") or "{}").encode("utf-8"))
        for key in ("review_comment_id", "minimum_comment_id"):
            value = receipt.get(key, 0)
            if type(value) is not int or value < 0:
                raise Blocked("invalid prior controller-update review watermark")
            watermark = max(watermark, value)
    return watermark


def validate_operator_policy(policy: dict[str, Any]) -> None:
    operators = policy.get("operators")
    if (
        type(policy.get("schema_version")) is not int
        or policy["schema_version"] != 1
        or policy.get("mode") != "enabled"
        or policy.get("assurance") != "operator-attested-session-review"
        or policy.get("acknowledgement") != "separate-context-declared-not-cryptographically-proven"
        or type(operators) is not list
        or len(operators) != 1
        or type(operators[0]) is not dict
        or operators[0].get("id") != 255721831
        or operators[0].get("login") != "crgasparoto-br"
    ):
        raise Blocked("controller-update operator policy is not the authorized single-operator policy")


def controller_update_snapshot(
    api: GitHub,
    *,
    repository: str,
    pull_number: int,
    expected_base_sha: str,
) -> dict[str, Any]:
    if repository != UPDATE_REPOSITORY or not SHA_RE.fullmatch(expected_base_sha):
        raise Blocked("invalid controller-update repository or dispatch base")
    pr = api.request(f"/repos/{repository}/pulls/{pull_number}")
    base = pr.get("base") or {}
    head = pr.get("head") or {}
    if (
        pr.get("number") != pull_number
        or pr.get("state") != "open"
        or pr.get("draft") is not False
        or base.get("ref") != BASE_REF
        or base.get("sha") != expected_base_sha
        or (base.get("repo") or {}).get("full_name") != repository
        or (head.get("repo") or {}).get("full_name") != repository
    ):
        raise Blocked("controller-update PR is not open against the exact dispatched main")
    base_sha = base.get("sha")
    head_sha = head.get("sha")
    if not isinstance(head_sha, str) or not SHA_RE.fullmatch(head_sha):
        raise Blocked("controller-update HEAD SHA is invalid")
    base_commit = api.request(f"/repos/{repository}/git/commits/{base_sha}")
    head_commit = api.request(f"/repos/{repository}/git/commits/{head_sha}")
    base_tree = (base_commit.get("tree") or {}).get("sha")
    head_tree = (head_commit.get("tree") or {}).get("sha")
    if (
        base_commit.get("sha") != base_sha
        or head_commit.get("sha") != head_sha
        or not isinstance(base_tree, str)
        or not SHA_RE.fullmatch(base_tree)
        or not isinstance(head_tree, str)
        or not SHA_RE.fullmatch(head_tree)
    ):
        raise Blocked("controller-update Git objects are not authenticated")

    changed_count = pr.get("changed_files")
    if type(changed_count) is not int or not 1 <= changed_count <= MAX_UPDATE_FILES:
        raise Blocked("controller-update diff is empty or exceeds the file limit")
    files = api.pages(f"/repos/{repository}/pulls/{pull_number}/files")
    if len(files) != changed_count:
        raise Blocked("controller-update file inventory is incomplete")
    normalized_files = []
    seen_paths: set[str] = set()
    for item in files:
        path = item.get("filename")
        status = item.get("status")
        blob_sha = item.get("sha")
        changes = item.get("changes")
        if (
            not isinstance(path, str)
            or not path
            or path in seen_paths
            or status not in {"added", "removed", "modified", "renamed", "copied", "changed"}
            or (blob_sha is not None and (not isinstance(blob_sha, str) or not SHA_RE.fullmatch(blob_sha)))
            or type(changes) is not int
            or changes < 0
        ):
            raise Blocked("controller-update file inventory is malformed")
        seen_paths.add(path)
        normalized_files.append({
            "filename": path,
            "status": status,
            "sha": blob_sha,
            "changes": changes,
        })
    diff_sha = sha256(canonical({
        "repository": repository,
        "pull_request": pull_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "base_tree_sha": base_tree,
        "head_tree_sha": head_tree,
        "files": sorted(normalized_files, key=lambda row: row["filename"]),
    }))
    return {
        "repository": repository,
        "pull_request": pull_number,
        "base_ref": BASE_REF,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "base_tree_sha": base_tree,
        "head_tree_sha": head_tree,
        "diff_sha256": diff_sha,
    }


def validate_controller_update_review(
    comment: dict[str, Any],
    *,
    snapshot: dict[str, Any],
    operator_policy: dict[str, Any],
    watermark: int,
) -> dict[str, Any]:
    user = comment.get("user") or {}
    operator = operator_policy["operators"][0]
    if (
        type(user) is not dict
        or user.get("type") != "User"
        or type(user.get("id")) is not int
        or user.get("id") != operator["id"]
        or str(user.get("login", "")).casefold() != operator["login"].casefold()
        or type(comment.get("id")) is not int
        or comment["id"] <= watermark
        or not isinstance(comment.get("created_at"), str)
        or not comment["created_at"]
        or comment.get("created_at") != comment.get("updated_at")
    ):
        raise Blocked("controller-update review author, edit state, or watermark is invalid")
    body = comment.get("body")
    if not isinstance(body, str) or not body.startswith(UPDATE_REVIEW_PREFIX):
        raise Blocked("controller-update review marker is missing")
    report = strict_json(body[len(UPDATE_REVIEW_PREFIX):].encode("utf-8"), limit=60_000)
    expected_fields = {
        "schema_version", "identity", "assurance", "acknowledgement",
        "implementation_context", "audit_context", "separate_context_attested",
        "conclusion", "findings",
    }
    if (
        set(report) != expected_fields
        or type(report.get("schema_version")) is not int
        or report["schema_version"] != 1
        or report.get("identity") != snapshot
        or report.get("assurance") != UPDATE_ASSURANCE
        or report.get("acknowledgement") != UPDATE_ACKNOWLEDGEMENT
        or report.get("separate_context_attested") is not True
        or report.get("conclusion") != "approved"
        or report.get("findings") != []
    ):
        raise Blocked("controller-update review is not favorable for the exact diff")
    implementation_context = report.get("implementation_context")
    audit_context = report.get("audit_context")
    if (
        not isinstance(implementation_context, str)
        or not isinstance(audit_context, str)
        or not 8 <= len(implementation_context) <= 300
        or not 8 <= len(audit_context) <= 300
        or implementation_context.strip() != implementation_context
        or audit_context.strip() != audit_context
        or implementation_context == audit_context
    ):
        raise Blocked("controller-update implementation and review contexts are not distinct")
    return report


def latest_controller_update_review(comments: list[dict[str, Any]]) -> dict[str, Any]:
    marked = [
        comment for comment in comments
        if isinstance(comment.get("body"), str)
        and comment["body"].startswith(UPDATE_REVIEW_PREFIX)
    ]
    if not marked:
        raise Blocked("no controller-update review attestation recorded")
    if any(type(comment.get("id")) is not int or comment["id"] < 1 for comment in marked):
        raise Blocked("controller-update review comment inventory is malformed")
    return max(marked, key=lambda comment: comment["id"])


@dataclass(frozen=True)
class CheckIdentity:
    check_id: int
    external_id: str
    head_sha: str
    check_name: str = CHECK_NAME


class GitHub:
    """Authenticated GitHub REST API wrapper using the supplied short-lived token."""

    def __init__(self, token: str):
        if not token:
            raise Blocked("GitHub API token is missing")
        self.token = token

    def request(self, path: str, *, method: str = "GET", data: dict[str, Any] | None = None) -> Any:
        if not path.startswith("/repos/") or ".." in path.split("/"):
            raise Blocked("unexpected GitHub API path")
        command = ["gh", "api", "--method", method, path]
        if data is not None:
            command.extend(["--input", "-"])
        result = subprocess.run(
            command,
            input=canonical(data) if data is not None else None,
            capture_output=True,
            check=False,
            timeout=90,
            env={**os.environ, "GH_TOKEN": self.token},
        )
        if result.returncode:
            status_match = re.search(rb"\bHTTP\s+([1-5][0-9]{2})\b", result.stderr, re.IGNORECASE)
            status = status_match.group(1).decode("ascii") if status_match else "unknown"
            raise Blocked(f"GitHub API {method} failed with HTTP {status}")
        if len(result.stdout) > MAX_RESPONSE_BYTES:
            raise Blocked("GitHub API response exceeded size limit")
        return json.loads(result.stdout)

    def pages(self, path: str, *, field: str | None = None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        total: int | None = None
        for page in range(1, MAX_PAGE_COUNT + 1):
            separator = "&" if "?" in path else "?"
            response = self.request(f"{path}{separator}per_page=100&page={page}")
            batch = response.get(field) if field else response
            if field:
                count = response.get("total_count")
                if type(count) is not int or count < 0 or (total is not None and count != total):
                    raise Blocked("paginated GitHub inventory changed or is malformed")
                total = count
            if not isinstance(batch, list) or not all(type(row) is dict for row in batch):
                raise Blocked("GitHub returned an invalid paginated inventory")
            rows.extend(batch)
            if total is not None:
                if len(rows) > total:
                    raise Blocked("GitHub inventory exceeded its declared count")
                if len(rows) == total:
                    return rows
            elif len(batch) < 100:
                return rows
        raise Blocked("GitHub inventory exceeded the pagination limit")


def ensure_pending_check(
    api: GitHub,
    *,
    repository: str,
    head_sha: str,
    app_id: int,
    external_id: str,
    details_url: str,
    check_name: str = CHECK_NAME,
) -> CheckIdentity:
    path = f"/repos/{repository}/commits/{head_sha}/check-runs?filter=all"

    def find() -> list[dict[str, Any]]:
        rows = api.pages(path, field="check_runs")
        matching_id = [
            row for row in rows
            if row.get("name") == check_name and row.get("external_id") == external_id
        ]
        if any((row.get("app") or {}).get("id") != app_id for row in matching_id):
            raise Blocked("homonymous check has an untrusted App identity")
        if any(row.get("head_sha") != head_sha for row in matching_id):
            raise Blocked("check external ID is bound to another HEAD")
        if len(matching_id) > 1:
            raise Blocked("ambiguous check exists for this evaluation")
        return matching_id

    matches = find()
    if matches:
        current = matches[0]
        if current.get("status") != "in_progress" or current.get("conclusion") is not None:
            raise Blocked("this workflow attempt already has a terminal check")
        return CheckIdentity(current["id"], external_id, head_sha, check_name)

    title = (
    "Controller update authorization in progress"
    if check_name == UPDATE_CHECK_NAME
    else "Approval evaluation in progress"
    )
    body = {
        "name": check_name,
        "head_sha": head_sha,
        "external_id": external_id,
        "details_url": details_url,
        "status": "in_progress",
        "output": {
            "title": title,
            "summary": "Authorization is withheld while exact-SHA evidence is revalidated.",
        },
    }
    try:
        created = api.request(f"/repos/{repository}/check-runs", method="POST", data=body)
    except (Blocked, OSError, subprocess.SubprocessError):
        # A single authenticated readback reconciles an uncertain POST. Never POST twice.
        matches = find()
        if len(matches) != 1:
            raise Blocked("Check API write outcome is uncertain; no retry was attempted")
        created = matches[0]
    if (
        type(created.get("id")) is not int
        or created["id"] < 1
        or not check_origin_matches(
            created, app_id=app_id, head_sha=head_sha, external_id=external_id, check_name=check_name
        )
        or created.get("status") != "in_progress"
    ):
        raise Blocked("created check failed authenticated exact-SHA readback")
    return CheckIdentity(created["id"], external_id, head_sha, check_name)


def finish_check(
    api: GitHub,
    identity: CheckIdentity,
    *,
    repository: str,
    app_id: int,
    conclusion: str,
    receipt: dict[str, Any],
    details_url: str,
) -> None:
    if conclusion not in {"success", "failure"}:
        raise Blocked("invalid terminal check conclusion")
    body = {
        "status": "completed",
        "conclusion": conclusion,
        "details_url": details_url,
        "output": {
            "title": (
                "Controller update authorized"
                if conclusion == "success" and identity.check_name == UPDATE_CHECK_NAME
                else "Independent approval granted"
                if conclusion == "success"
                else "Authorization withheld"
            ),
            "summary": (
                "The exact controller diff was reviewed and explicitly authorized."
                if conclusion == "success" and identity.check_name == UPDATE_CHECK_NAME
                else "Exact-SHA operator-attested review verified."
                if conclusion == "success"
                else "The current operator review or evidence is invalid, missing, stale, or revoked."
            )
            ,
            "text": json.dumps(receipt, sort_keys=True, separators=(",", ":")),
        },
    }
    try:
        result = api.request(
            f"/repos/{repository}/check-runs/{identity.check_id}", method="PATCH", data=body
        )
    except (Blocked, OSError, subprocess.SubprocessError):
        # One readback only: a lost ACK is not permission to submit another check.
        result = api.request(f"/repos/{repository}/check-runs/{identity.check_id}")
    if (
        not check_origin_matches(
            result,
            app_id=app_id,
            head_sha=identity.head_sha,
            external_id=identity.external_id,
            check_name=identity.check_name,
        )
        or result.get("status") != "completed"
        or result.get("conclusion") != conclusion
        or result.get("id") != identity.check_id
    ):
        raise Blocked("terminal check publication was not authenticated by readback")


def extract_sources(packet: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    files = packet.get("sources")
    passed_tests = packet.get("passed_tests")
    if (
        type(files) is not dict
        or not all(isinstance(path, str) and isinstance(content, str) for path, content in files.items())
        or not isinstance(passed_tests, list)
        or not all(isinstance(item, str) for item in passed_tests)
    ):
        raise Blocked("trusted review packet has invalid source/test shape")
    return files, set(passed_tests)


def verify_substantive_review(
    comment: dict[str, Any],
    packet: dict[str, Any],
    operator_policy: dict[str, Any],
    files: dict[str, str],
    passed_tests: set[str],
) -> dict[str, str]:
    report = validate_operator_comment(
        comment,
        identity=packet["identity"],
        controller_policy={
            "assurance": "operator-attested-session-review",
            "acknowledgement": "separate-context-declared-not-cryptographically-proven",
        },
        operator_policy=operator_policy,
        watermark=0,
    )
    if "workflow_change" in report:
        raise Blocked("workflow-change review evidence cannot yet be authenticated")
    unsigned = {key: value for key, value in packet.items() if key != "evidence_sha256"}
    if (
        packet.get("evidence_sha256") != sha256(canonical(unsigned))
        or packet.get("sources") != files
        or type(packet.get("passed_tests")) is not list
        or not all(isinstance(item, str) for item in packet["passed_tests"])
        or set(packet["passed_tests"]) != passed_tests
    ):
        raise Blocked("review evidence packet digest, sources or test results differ")
    requirements = packet.get("requirements")
    rows = report["requirements"]
    if (
        type(requirements) is not list or not requirements
        or any(type(item) is not dict or not isinstance(item.get("candidate_key"), str) for item in requirements)
        or type(rows) is not list
        or any(type(row) is not dict or not isinstance(row.get("candidate_key"), str) for row in rows)
    ):
        raise Blocked("canonical requirement inventory is missing or malformed")
    keys = [item["candidate_key"] for item in requirements]
    if len(set(keys)) != len(keys) or len(rows) != len(keys) or {row.get("candidate_key") for row in rows} != set(keys):
        raise Blocked("review requirements do not cover the canonical inventory")
    for row in rows:
        if (
            set(row) != {"candidate_key", "analysis", "sources", "controls"}
            or not isinstance(row["analysis"], str) or len(row["analysis"].strip()) < 40
            or type(row["sources"]) is not list or not 1 <= len(row["sources"]) <= 20
            or type(row["controls"]) is not list or len(row["controls"]) != 3
        ):
            raise Blocked("requirement analysis, sources or controls are incomplete")
        for source in row["sources"]:
            if type(source) is not dict or set(source) != {"path", "start_line", "end_line", "sha256"}:
                raise Blocked("invalid review source anchor")
            path, start, end = source["path"], source["start_line"], source["end_line"]
            if not isinstance(path, str) or path not in files or type(start) is not int or type(end) is not int:
                raise Blocked("review source is not in the frozen inventory")
            lines = files[path].splitlines()
            if not 1 <= start <= end <= len(lines) or source["sha256"] != sha256(
                "\n".join(lines[start - 1:end]).encode("utf-8")
            ):
                raise Blocked("review source lines or digest differ from frozen source")
        controls = row["controls"]
        if (
            any(
                type(control) is not dict or set(control) != {"kind", "test_case_id", "rationale"}
                or not isinstance(control.get("kind"), str) or not isinstance(control.get("test_case_id"), str)
                for control in controls
            )
            or {control["kind"] for control in controls} != {"positive", "negative", "regression"}
            or len({control["test_case_id"] for control in controls}) != 3
        ):
            raise Blocked("distinct positive, negative and regression controls are required")
        for control in controls:
            if (
                not isinstance(control["test_case_id"], str)
                or control["test_case_id"] not in passed_tests
                or not isinstance(control["rationale"], str)
                or len(control["rationale"].strip()) < 25
            ):
                raise Blocked("review control was not passed or lacks a relevant rationale")
    if not isinstance(report["sessions"]["implementation"], str):
        raise Blocked("implementation provenance cannot yet be authenticated")
    return {"fingerprint": sha256(comment["body"].encode("utf-8"))}


def review_receipt(
    *,
    review: dict[str, Any],
    identity: dict[str, Any],
    review_identity: dict[str, Any],
    preview_reconciliation: dict[str, Any],
    controller_policy_sha256: str,
    operator_policy_sha256: str,
    evidence_sha256: str,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "check_name": CHECK_NAME,
        "assurance": "operator-attested-session-review",
        "third_party_identity_proven": False,
        "identity": identity,
        "review_identity": review_identity,
        "merge_preview_reconciliation": preview_reconciliation,
        "controller_policy_sha256": controller_policy_sha256,
        "external_operator_policy_sha256": operator_policy_sha256,
        "product_base_policy_sha256": identity["policy_sha256"],
        "review_comment_id": review["id"],
        "minimum_comment_id": review["id"],
        "review_body_sha256": sha256(review["body"].encode("utf-8")),
        "evidence_sha256": evidence_sha256,
    }


class TrustedRuntime:
    """Compatibility name for the controller-owned evidence collector."""

    def __init__(self, root: Path | None = None):
        try:
            from .independent_evidence import IndependentCollector, load_policy
        except ImportError:
            from independent_evidence import IndependentCollector, load_policy

        policy_path = root / EVIDENCE_POLICY if root and (root / EVIDENCE_POLICY).exists() else Path(EVIDENCE_POLICY)
        self.policy = load_policy(policy_path)
        self.collector_class = IndependentCollector

    def bind(self, api: GitHub) -> None:
        try:
            from .independent_evidence import authenticated_target, linked_issue
        except ImportError:
            from independent_evidence import authenticated_target, linked_issue

        self.collector = self.collector_class(api, self.policy)
        self.api = api
        self._authenticated_target = authenticated_target
        self._linked_issue = linked_issue

        class Facade:
            def __init__(facade_self, owner: TrustedRuntime):
                facade_self.owner = owner

            def api(facade_self, path: str) -> Any:
                return facade_self.owner.api.request(path)

            def pages(facade_self, _repository: str, endpoint: str, *, field: str | None = None) -> list[dict[str, Any]]:
                return facade_self.owner.api.pages(f"/repos/{_repository}/{endpoint}", field=field)

            def linked_issue(facade_self, pr: dict[str, Any]) -> int:
                return facade_self.owner._linked_issue(pr, facade_self.owner.policy["issue_reference_pattern"])

            def target(facade_self, repository: str, pull_number: int, issue_number: int, _policy: bytes | None = None, *, pr: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
                identity, issue, _files = facade_self.owner._authenticated_target(
                    facade_self.owner.api, facade_self.owner.policy, pull_number
                )
                if repository != identity["repository"] or issue_number != identity["issue"]:
                    raise Blocked("authenticated target issue or repository differs")
                return identity, issue

            @staticmethod
            def reconcile_target(packet: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
                if packet.get("identity") != observed:
                    raise Blocked("authenticated target changed")
                return {
                    "certified_sha": observed["merge_preview_sha"],
                    "current_sha": observed["merge_preview_sha"],
                }

            @staticmethod
            def authorized_operator(_repository: str, user: dict[str, Any]) -> bool:
                return user.get("type") == "User"

        self.verifier = Facade(self)

        class ReviewFacade:
            @staticmethod
            def latest_review(comments: list[dict[str, Any]], operator_policy: dict[str, Any], *, watermark: int) -> dict[str, Any]:
                operators = operator_policy.get("operators", [])
                candidates = [
                    row for row in comments
                    if type(row.get("id")) is int and row["id"] > watermark
                    and type(row.get("user")) is dict
                    and row["user"].get("type") == "User"
                    and any(
                        type(operator) is dict
                        and row["user"].get("id") == operator.get("id")
                        and isinstance(row["user"].get("login"), str)
                        and isinstance(operator.get("login"), str)
                        and row["user"]["login"].casefold() == operator["login"].casefold()
                        for operator in operators
                    )
                    and isinstance(row.get("body"), str) and row["body"].startswith(REVIEW_PREFIX)
                ]
                if not candidates:
                    raise Blocked("no current operator review")
                return max(candidates, key=lambda row: row["id"])

            @staticmethod
            def review_snapshot(comment: dict[str, Any], repository: str, pull_number: int) -> dict[str, Any]:
                return {
                    "repository": repository, "pull_request": pull_number,
                    "id": comment.get("id"), "body_sha256": sha256(comment["body"].encode()),
                    "user": {
                        key: (comment.get("user") or {}).get(key)
                        for key in ("id", "login", "type")
                    },
                    "created_at": comment.get("created_at"),
                    "updated_at": comment.get("updated_at"),
                }

            @staticmethod
            def verify_review(comment: dict[str, Any], packet: dict[str, Any], policy: dict[str, Any], files: dict[str, str], passed: set[str]) -> dict[str, str]:
                return verify_substantive_review(comment, packet, policy, files, passed)

        self.session = ReviewFacade()

    def collect(self, repository: str, pull_number: int, issue_number: int) -> dict[str, Any]:
        if repository != self.policy["repository"]:
            raise Blocked("evidence repository differs from administrative policy")
        return self.collector.collect(
            pull_number,
            controller_sha=os.environ.get("GITHUB_WORKFLOW_SHA", "0" * 40),
            run_id=os.environ.get("GITHUB_RUN_ID", "0"),
            run_attempt=int(os.environ.get("GITHUB_RUN_ATTEMPT", "1")),
        )

    def target(
        self, repository: str, pull_number: int, issue_number: int,
        *, pr: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        identity, issue, _files = self._authenticated_target(
            self.api, self.policy, pull_number
        )
        if repository != identity["repository"] or issue_number != identity["issue"]:
            raise Blocked("authenticated target issue or repository differs")
        return identity, issue

    def recheck_inputs(self, packet: dict[str, Any], workflow_change: object = None) -> None:
        del workflow_change
        self.collector.revalidate(packet)

def evaluate_one(
    *,
    api: GitHub,
    runtime: TrustedRuntime,
    policy: dict[str, Any],
    operator_policy: dict[str, Any],
    repository: str,
    pull_number: int,
    app_id: int,
    workflow_sha: str,
    run_id: str,
    run_attempt: int,
    details_url: str,
) -> dict[str, Any]:
    pr = api.request(f"/repos/{repository}/pulls/{pull_number}")
    issue_number = runtime.verifier.linked_issue(pr)
    candidate = validate_candidate(
        pr, issue_number, repository, expected_pull_number=pull_number
    )
    policy_sha = sha256(canonical(policy))
    initial_identity, _issue = runtime.target(
        repository, pull_number, issue_number, pr=pr
    )
    if any(
        initial_identity.get(key) != value
        for key, value in candidate.items()
        if key != "merge_preview_sha"
    ) or initial_identity.get("merge_preview_sha") != candidate.get("merge_preview_sha"):
        raise Blocked("candidate identity changed during preflight")
    external_id = approval_external_id(
        identity=initial_identity,
        policy_sha=policy_sha,
        controller_sha=workflow_sha,
        run_id=run_id,
        run_attempt=run_attempt,
    )
    check = ensure_pending_check(
        api,
        repository=repository,
        head_sha=initial_identity["head_sha"],
        app_id=app_id,
        external_id=external_id,
        details_url=details_url,
    )
    receipt: dict[str, Any] = {
        "third_party_identity_proven": False,
        "workflow_sha": workflow_sha,
        "identity": initial_identity,
        "external_id": external_id,
    }
    try:
        require_product_authority_ready()
        packet = runtime.collect(repository, pull_number, issue_number)
        packet_identity = packet.get("identity")
        initial_preview_proof = validate_packet_preview(
            initial_identity, packet, runtime.verifier.reconcile_target
        )
        evidence_sha = evidence_digest(packet)
        comments = runtime.verifier.pages(repository, f"issues/{pull_number}/comments")
        all_checks = runtime.verifier.pages(
            repository,
            f"commits/{initial_identity['head_sha']}/check-runs?filter=all",
            field="check_runs",
        )
        watermark = prior_review_watermark(all_checks, app_id=app_id, head_sha=initial_identity["head_sha"])
        selected = runtime.session.latest_review(comments, operator_policy, watermark=watermark)
        snapshot = runtime.session.review_snapshot(selected, repository, pull_number)
        if not runtime.verifier.authorized_operator(repository, selected["user"]):
            raise Blocked("operator permission is not currently authorized")
        report = validate_operator_comment(
            selected,
            identity=packet["identity"],
            controller_policy=policy,
            operator_policy=operator_policy,
            watermark=watermark,
        )
        files, passed_tests = extract_sources(packet)
        verified = runtime.session.verify_review(selected, packet, operator_policy, files, passed_tests)
        receipt = review_receipt(
            review=selected,
            identity=initial_identity,
            review_identity=packet_identity,
            preview_reconciliation=initial_preview_proof,
            controller_policy_sha256=policy_sha,
            operator_policy_sha256=policy["operator_policy_sha256"],
            evidence_sha256=evidence_sha,
        )
        receipt["review_fingerprint"] = verified["fingerprint"]
        receipt.update({
            "controller_sha": workflow_sha,
            "app_id": app_id,
            "external_id": external_id,
            "run_id": run_id,
            "run_attempt": run_attempt,
        })

        latest = runtime.verifier.api(f"/repos/{repository}/issues/comments/{selected['id']}")
        if runtime.session.review_snapshot(latest, repository, pull_number) != snapshot:
            raise Blocked("operator review changed during evaluation")
        final_comments = runtime.verifier.pages(repository, f"issues/{pull_number}/comments")
        final_selected = runtime.session.latest_review(final_comments, operator_policy, watermark=watermark)
        if runtime.session.review_snapshot(final_selected, repository, pull_number) != snapshot:
            raise Blocked("a newer review superseded the selected review")
        runtime.recheck_inputs(packet, report.get("workflow_change"))
        final_pr = runtime.verifier.api(f"/repos/{repository}/pulls/{pull_number}")
        final_identity, _issue = runtime.target(
            repository, pull_number, issue_number, pr=final_pr
        )
        final_preview_proof = runtime.verifier.reconcile_target(packet, final_identity)
        if (
            type(final_preview_proof) is not dict
            or final_preview_proof != initial_preview_proof
            or any(
                final_identity.get(key) != value
                for key, value in initial_identity.items()
                if key != "merge_preview_sha"
            )
        ):
            raise Blocked("base, HEAD, preview, tree, issue, or evidence changed during evaluation")
        final_review = runtime.verifier.api(f"/repos/{repository}/issues/comments/{selected['id']}")
        if runtime.session.review_snapshot(final_review, repository, pull_number) != snapshot:
            raise Blocked("operator review changed before check publication")
        final_selected = runtime.session.latest_review(
            runtime.verifier.pages(repository, f"issues/{pull_number}/comments"),
            operator_policy,
            watermark=watermark,
        )
        if runtime.session.review_snapshot(final_selected, repository, pull_number) != snapshot:
            raise Blocked("a newer review superseded the selected review")
    except (Blocked, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Blocked) else f"trusted verifier rejected input ({type(exc).__name__})"
        receipt["block_reason"] = reason[:300]
        finish_check(
            api,
            check,
            repository=repository,
            app_id=app_id,
            conclusion="failure",
            receipt=receipt,
            details_url=details_url,
        )
        return {
            "pull_request": pull_number,
            "state": "blocked",
            "reason": reason[:300],
            "resumption_condition": RESUMPTION_CONDITION,
        }
    finish_check(
        api,
        check,
        repository=repository,
        app_id=app_id,
        conclusion="success",
        receipt=receipt,
        details_url=details_url,
    )
    return {"pull_request": pull_number, "state": "approved", "head_sha": initial_identity["head_sha"]}


def authorize_controller_update(
    *,
    api: GitHub,
    policy: dict[str, Any],
    pull_number: int,
    expected_base_sha: str,
    operator_policy_raw: bytes,
    workflow_sha: str,
    run_id: str,
    run_attempt: int,
    app_id: int,
    actor_id: str,
    event_name: str,
    ref: str,
    explicitly_authorized: str,
    details_url: str,
) -> dict[str, Any]:
    validate_run_context(event_name=event_name, ref=ref, actor_id=actor_id)
    if event_name != "workflow_dispatch" or explicitly_authorized != "true":
        raise Blocked("controller update requires an explicit authorized workflow_dispatch")
    if type(pull_number) is not int or pull_number < 1:
        raise Blocked("controller-update PR number must be positive")
    if (
        not SHA_RE.fullmatch(workflow_sha)
        or not isinstance(run_id, str)
        or not run_id.isdigit()
        or type(run_attempt) is not int
        or run_attempt < 1
        or type(app_id) is not int
        or app_id < 1
    ):
        raise Blocked("controller-update workflow run identity is invalid")
    operator_policy = strict_json(operator_policy_raw)
    validate_operator_policy(operator_policy)
    snapshot = controller_update_snapshot(
        api,
        repository=UPDATE_REPOSITORY,
        pull_number=pull_number,
        expected_base_sha=expected_base_sha,
    )
    external_id = approval_external_id(
        identity={"target": snapshot, "app_id": app_id},
        policy_sha=sha256(canonical(policy)),
        controller_sha=workflow_sha,
        run_id=run_id,
        run_attempt=run_attempt,
        check_name=UPDATE_CHECK_NAME,
    )
    check = ensure_pending_check(
        api,
        repository=UPDATE_REPOSITORY,
        head_sha=snapshot["head_sha"],
        app_id=app_id,
        external_id=external_id,
        details_url=details_url,
        check_name=UPDATE_CHECK_NAME,
    )
    watermark = 0
    try:
        checks = api.pages(
            f"/repos/{UPDATE_REPOSITORY}/commits/{snapshot['head_sha']}/check-runs?filter=all",
            field="check_runs",
        )
        watermark = controller_update_watermark(
            checks, app_id=app_id, head_sha=snapshot["head_sha"]
        )
        comments = api.pages(f"/repos/{UPDATE_REPOSITORY}/issues/{pull_number}/comments")
        selected = latest_controller_update_review(comments)
        report = validate_controller_update_review(
            selected,
            snapshot=snapshot,
            operator_policy=operator_policy,
            watermark=watermark,
        )
        latest_snapshot = controller_update_snapshot(
            api,
            repository=UPDATE_REPOSITORY,
            pull_number=pull_number,
            expected_base_sha=expected_base_sha,
        )
        if latest_snapshot != snapshot:
            raise Blocked("controller-update diff changed during authorization")
        latest_comment = api.request(
            f"/repos/{UPDATE_REPOSITORY}/issues/comments/{selected['id']}"
        )
        critical_comment_fields = (
            "id", "body", "created_at", "updated_at",
        )
        if any(latest_comment.get(key) != selected.get(key) for key in critical_comment_fields):
            raise Blocked("controller-update review changed during authorization")
        latest_user = latest_comment.get("user") or {}
        selected_user = selected.get("user") or {}
        if any(
            latest_user.get(key) != selected_user.get(key)
            for key in ("id", "login", "type")
        ):
            raise Blocked("controller-update review author changed during authorization")
        final_comments = api.pages(f"/repos/{UPDATE_REPOSITORY}/issues/{pull_number}/comments")
        final_selected = latest_controller_update_review(final_comments)
        if final_selected["id"] != selected["id"]:
            raise Blocked("a newer controller-update review superseded the selected review")
        final_checks = api.pages(
            f"/repos/{UPDATE_REPOSITORY}/commits/{snapshot['head_sha']}/check-runs?filter=all",
            field="check_runs",
        )
        final_watermark = controller_update_watermark(
            final_checks, app_id=app_id, head_sha=snapshot["head_sha"]
        )
        if final_watermark != watermark:
            raise Blocked("controller-update review watermark changed during authorization")
        receipt = {
            "schema_version": 1,
            "check_name": UPDATE_CHECK_NAME,
            "identity": snapshot,
            "policy_sha256": sha256(operator_policy_raw),
            "review_comment_id": selected["id"],
            "minimum_comment_id": selected["id"],
            "review_body_sha256": sha256(selected["body"].encode("utf-8")),
            "workflow_sha": workflow_sha,
            "controller_policy_sha256": sha256(canonical(policy)),
            "external_id": external_id,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "admin_dispatch_actor_id": int(actor_id),
            "app_id": app_id,
            "assurance": UPDATE_ASSURANCE,
            "third_party_identity_proven": False,
            "review_contexts": {
                "implementation": report["implementation_context"],
                "audit": report["audit_context"],
                "separate_context_attested": True,
            },
        }
    except (Blocked, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Blocked) else f"update verifier rejected input ({type(exc).__name__})"
        failure_receipt = {
            "schema_version": 1,
            "check_name": UPDATE_CHECK_NAME,
            "identity": snapshot,
            "external_id": external_id,
            "minimum_comment_id": watermark,
            "block_reason": reason[:300],
            "third_party_identity_proven": False,
        }
        finish_check(
            api,
            check,
            repository=UPDATE_REPOSITORY,
            app_id=app_id,
            conclusion="failure",
            receipt=failure_receipt,
            details_url=details_url,
        )
        return {
            "pull_request": pull_number,
            "state": "blocked",
            "reason": reason[:300],
            "resumption_condition": (
                "Publish a new immutable review bound to the exact diff, then perform one authorized "
                "workflow_dispatch; do not retry an unchanged review or candidate."
            ),
        }
    finish_check(
        api,
        check,
        repository=UPDATE_REPOSITORY,
        app_id=app_id,
        conclusion="success",
        receipt=receipt,
        details_url=details_url,
    )
    return {
        "pull_request": pull_number,
        "state": "authorized",
        "head_sha": snapshot["head_sha"],
        "diff_sha256": snapshot["diff_sha256"],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", type=Path, default=Path(POLICY_FILE))
    parser.add_argument("--trusted-root", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--update-preflight", action="store_true")
    mode.add_argument("--authorize-controller-update", action="store_true")
    parser.add_argument("--controller-update-pr-number", type=int, default=0)
    parser.add_argument("--pull-number", type=int, default=0)
    parser.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--actor-id", default=os.environ.get("GITHUB_ACTOR_ID", ""))
    parser.add_argument("--dispatch-base-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument(
        "--explicitly-authorized", default=os.environ.get("AUTHORIZE_CONTROLLER_UPDATE", "")
    )
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    parser.add_argument("--run-attempt", type=int, default=int(os.environ.get("GITHUB_RUN_ATTEMPT", "0")))
    parser.add_argument("--workflow-sha", default=os.environ.get("GITHUB_WORKFLOW_SHA", ""))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        policy = load_policy(args.policy)
        validate_run_context(event_name=args.event_name, ref=args.ref, actor_id=args.actor_id)
        if args.preflight:
            configured_app_id = os.environ.get("APP_ID", "")
            active = activation_allowed(
                policy, os.environ.get("AUTHORITY_ENABLED", ""), configured_app_id
            )
            if active:
                require_product_authority_ready()
            output_path = os.environ.get("GITHUB_OUTPUT")
            if output_path:
                with Path(output_path).open("a", encoding="utf-8") as output:
                    output.write(f"active={'true' if active else 'false'}\n")
            print("Activation preflight: enabled" if active else "Activation preflight: inactive")
            return 0
        if args.update_preflight or args.authorize_controller_update:
            configured_app_id = os.environ.get("APP_ID", "")
            validate_update_activation(
                enabled_setting=os.environ.get("CONTROLLER_UPDATES_ENABLED", ""),
                configured_app_id=configured_app_id,
                event_name=args.event_name,
                explicitly_authorized=args.explicitly_authorized,
                pull_number=args.controller_update_pr_number,
            )
            if args.update_preflight:
                print("Controller update preflight: enabled")
                return 0
            token = os.environ.get("APP_INSTALLATION_TOKEN", "")
            api = GitHub(token)
            operator_policy_raw = Path(policy["operator_policy_path"]).read_bytes()
            result = authorize_controller_update(
                api=api,
                policy=policy,
                pull_number=args.controller_update_pr_number,
                expected_base_sha=args.dispatch_base_sha,
                operator_policy_raw=operator_policy_raw,
                workflow_sha=args.workflow_sha,
                run_id=args.run_id,
                run_attempt=args.run_attempt,
                app_id=int(configured_app_id),
                actor_id=args.actor_id,
                event_name=args.event_name,
                ref=args.ref,
                explicitly_authorized=args.explicitly_authorized,
                details_url=(
                    f"https://github.com/{os.environ.get('GITHUB_REPOSITORY', '')}"
                    f"/actions/runs/{args.run_id}"
                ),
            )
            print(json.dumps(result, sort_keys=True))
            return 0 if result["state"] == "authorized" else 2
        if args.controller_update_pr_number:
            raise Blocked("controller-update PR requires the explicit authorization mode")
        configured_app_id = os.environ.get("APP_ID", "")
        if not activation_allowed(
            policy, os.environ.get("AUTHORITY_ENABLED", ""), configured_app_id
        ):
            raise Blocked("controller is inactive; no approval check was emitted")
        require_product_authority_ready()
        app_id = policy["app_id"]
        if not SHA_RE.fullmatch(args.workflow_sha):
            raise Blocked("workflow source SHA is missing")
        if not args.run_id.isdigit() or args.run_attempt < 1:
            raise Blocked("workflow run identity is missing")
        token = os.environ.get("APP_INSTALLATION_TOKEN", "")
        api = GitHub(token)
        os.environ["GH_TOKEN"] = token
        policy_raw = Path(policy["operator_policy_path"]).read_bytes()
        if sha256(policy_raw) != policy["operator_policy_sha256"]:
            raise Blocked("operator policy does not match its versioned digest")
        evidence_policy_raw = Path(policy["evidence_policy_path"]).read_bytes()
        if sha256(evidence_policy_raw) != policy["evidence_policy_sha256"]:
            raise Blocked("evidence policy does not match its versioned digest")
        operator_policy = strict_json(policy_raw)
        runtime = TrustedRuntime(args.trusted_root)
        runtime.bind(api)
        if args.pull_number:
            if args.pull_number < 1:
                raise Blocked("pull request number must be positive or zero for reconciliation")
            numbers = [args.pull_number]
        else:
            open_prs = api.pages(f"/repos/{policy['repository']}/pulls?state=open&base={BASE_REF}")
            limit = policy["reconciliation"]["maximum_open_pull_requests"]
            numbers = select_pull_numbers(open_prs, limit)
        results = [
            evaluate_one(
                api=api,
                runtime=runtime,
                policy=policy,
                operator_policy=operator_policy,
                repository=policy["repository"],
                pull_number=number,
                app_id=app_id,
                workflow_sha=args.workflow_sha,
                run_id=args.run_id,
                run_attempt=args.run_attempt,
                details_url=f"https://github.com/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{args.run_id}",
            )
            for number in numbers
        ]
        print(json.dumps(results, sort_keys=True))
        return 0 if all(row["state"] == "approved" for row in results) else 2
    except (Blocked, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(
            f"BLOCKED: {type(exc).__name__}: {exc}\n"
            f"Resumption condition: {RESUMPTION_CONDITION}",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
