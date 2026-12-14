#!/usr/bin/env python3
"""Deterministic operator-attested review contract; NOT third-party identity proof.

No model calls, private key, candidate execution, administrative writes or merge.
A protected-base policy must explicitly opt into this weaker trust model.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import PurePosixPath
from urllib.parse import urlsplit

PREFIX = "SOLVERIT_SESSION_REVIEW_V1\n"
ASSURANCE = "operator-attested-session-review"
ACKNOWLEDGEMENT = "separate-context-declared-not-cryptographically-proven"
CHECK_NAME = "Verify session review (exact SHA)"
POLICY_PATH = ".github/session-review-policy.json"
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
MAX_BODY = 60000
PROVENANCE_TYPE = "github-implementation-provenance"


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def strict_json(raw: str, *, limit: int = MAX_BODY) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    if type(limit) is not int or limit <= 0:
        raise ValueError("JSON byte limit must be a positive integer")
    if len(raw.encode("utf-8")) > limit:
        message = "review payload exceeds bounded size" if limit == MAX_BODY else "JSON payload exceeds bounded size"
        raise ValueError(message)
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def validate_provenance_policy_option(policy: dict) -> None:
    """Check opt-in shape in enabled and disabled trusted session modes."""
    baseline = {"schema_version", "mode", "assurance", "acknowledgement", "operators"}
    require(isinstance(policy, dict) and set(policy) in (baseline, baseline | {"implementation_provenance"}),
            "unexpected policy fields")
    if "implementation_provenance" in policy:
        provenance = policy["implementation_provenance"]
        require(isinstance(provenance, dict) and set(provenance) == {"mode", "type"}
                and provenance["mode"] in {"enabled", "disabled"}
                and provenance["type"] == PROVENANCE_TYPE,
                "invalid trusted implementation-provenance policy")


def validate_policy(policy: dict) -> None:
    validate_provenance_policy_option(policy)
    require(type(policy["schema_version"]) is int and policy["schema_version"] == 1, "unsupported policy version")
    require(policy["mode"] == "enabled", "session-review policy is disabled or absent in trusted base")
    require(policy["assurance"] == ASSURANCE and policy["acknowledgement"] == ACKNOWLEDGEMENT,
            "policy must explicitly accept single-operator limitations")
    users = policy["operators"]
    require(isinstance(users, list) and bool(users), "explicit operator allowlist required")
    require(all(isinstance(u, dict) and set(u) == {"id", "login"}
                and type(u["id"]) is int and u["id"] > 0
                and isinstance(u["login"], str) and re.fullmatch(r"[A-Za-z0-9-]+", u["login"])
                for u in users), "invalid operator identity")
    require(len({u["id"] for u in users}) == len(users), "duplicate operator identity")


def allowed(comment: dict, policy: dict) -> bool:
    user = comment.get("user") or {}
    return user.get("type") != "Bot" and any(
        user.get("id") == item["id"] and str(user.get("login", "")).casefold() == item["login"].casefold()
        for item in policy["operators"]
    )


def latest_review(comments: list[dict], policy: dict, *, watermark: int = 0) -> dict:
    """Never fall back to an old approval after edit, rejection or deletion."""
    candidates = [c for c in comments if allowed(c, policy)
                  and isinstance(c.get("body"), str) and c["body"].startswith(PREFIX)]
    require(bool(candidates), "no operator-attested review recorded")
    selected = max(candidates, key=lambda c: c["id"])
    require(type(selected.get("id")) is int and selected["id"] >= watermark,
            "latest review deleted or superseded; a new review is required")
    require(selected.get("created_at") == selected.get("updated_at"),
            "edited review is revoked; submit a new immutable review")
    return selected


def review_snapshot(comment: dict, repo: str, pull_request: int) -> dict:
    """Compare only security-critical fields across GitHub REST response shapes.

    Presentation metadata (pin, avatar caches, GitHub App details) is not
    authoritative. The issue binding and immutable review fields are.
    """
    require(isinstance(comment, dict), "invalid review comment")
    user = comment.get("user")
    require(isinstance(user, dict), "review author missing")
    require(type(comment.get("id")) is int and comment["id"] > 0, "review comment ID missing")
    require(isinstance(comment.get("body"), str), "review body missing")
    require(type(user.get("id")) is int and user["id"] > 0
            and isinstance(user.get("login"), str) and bool(user["login"])
            and user.get("type") == "User", "review author identity missing")
    require(isinstance(comment.get("url"), str) and isinstance(comment.get("issue_url"), str),
            "review REST links are missing")
    comment_url, issue_url = urlsplit(comment["url"]), urlsplit(comment["issue_url"])
    require(comment_url.scheme == issue_url.scheme == "https"
            and bool(comment_url.netloc) and comment_url.netloc == issue_url.netloc
            and not any((comment_url.query, comment_url.fragment, issue_url.query, issue_url.fragment))
            and comment_url.path == f"/repos/{repo}/issues/comments/{comment['id']}"
            and issue_url.path == f"/repos/{repo}/issues/{pull_request}",
            "review is not linked to the authenticated PR")
    require(all(isinstance(comment.get(k), str) and bool(comment[k])
                for k in ("created_at", "updated_at")), "review timestamps missing")
    return {"id": comment["id"], "body": comment["body"], "user_id": user["id"],
            "user_login": user["login"], "user_type": user["type"],
            "url": comment["url"], "issue_url": comment["issue_url"],
            "created_at": comment["created_at"],
            "updated_at": comment["updated_at"]}


def validate_identity(identity: dict) -> None:
    require(set(identity) == {"repository", "pull_request", "issue", "base_ref", "base_sha", "head_sha",
                              "tree_sha", "merge_preview_sha", "issue_sha256", "policy_sha256"}, "identity fields differ")
    require(isinstance(identity["repository"], str) and
            re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", identity["repository"]), "invalid repository")
    require(all(type(identity[k]) is int and identity[k] > 0 for k in ("pull_request", "issue")),
            "positive PR and issue numbers required")
    require(identity["base_ref"] in {"develop", "main"}, "unsupported base")
    require(all(isinstance(identity[k], str) and SHA.fullmatch(identity[k])
                for k in ("base_sha", "head_sha", "tree_sha", "merge_preview_sha")), "exact SHAs required")
    require(all(isinstance(identity[k], str) and DIGEST.fullmatch(identity[k])
                for k in ("issue_sha256", "policy_sha256")), "immutable source digests required")


def review_identity_compatible(report: dict, packet: dict) -> None:
    """Bind the opinion to the material tree; tolerate a base advance only via fork-point provenance.

    tree_sha must always match: a rebase that preserves the tree (same
    content, new HEAD) does not void the opinion — head_sha and
    merge_preview_sha may differ with the same tree and same base, and only
    the technical evidence is re-executed on the new HEAD. base_sha may
    differ only on the fork-point route: the implementation chain must be
    anchored at a fork point (provenance route active), and a
    merge_preview_sha difference additionally requires the packet's certified
    preview reconciliation to name the preview the reviewer approved. Any
    other difference voids the opinion.
    """
    report_identity, packet_identity = report["identity"], packet["identity"]
    require(report_identity["tree_sha"] == packet_identity["tree_sha"],
            "review identity is stale: material tree changed")
    differing = {k for k in report_identity if report_identity[k] != packet_identity.get(k)}
    require(differing <= {"head_sha", "merge_preview_sha", "base_sha"},
            "review identity is stale or belongs to another delivery")
    if "base_sha" in differing:
        sessions = report.get("sessions")
        provenance_active = (isinstance(sessions, dict)
                             and isinstance(sessions.get("implementation"), dict)
                             and isinstance(packet.get("implementation_provenance"), dict))
        require(provenance_active and differing <= {"base_sha", "merge_preview_sha"},
                "review identity is stale or belongs to another delivery")
        if "merge_preview_sha" in differing:
            reconciliation = packet.get("merge_preview_reconciliation")
            require(isinstance(reconciliation, dict)
                    and reconciliation.get("certified_sha") == report_identity["merge_preview_sha"],
                    "review identity is stale or belongs to another delivery")


def verify_requirements(rows: list, requirements: list, files: dict[str, str], passed_tests: set[str]) -> None:
    """Reconcile all canonical obligations with exact source and executed controls."""
    expected = {item["candidate_key"] for item in requirements}
    require(bool(expected) and isinstance(rows, list) and len(rows) == len(expected), "incomplete requirement inventory")
    require(all(isinstance(row, dict) for row in rows), "requirement rows must be objects")
    require({row.get("candidate_key") for row in rows} == expected, "requirement keys are missing or foreign")
    for row in rows:
        require(set(row) == {"candidate_key", "analysis", "sources", "controls"}, "invalid requirement row")
        require(isinstance(row["analysis"], str) and len(row["analysis"].strip()) >= 40,
                "requirement-specific semantic analysis required")
        sources = row["sources"]
        require(isinstance(sources, list) and 0 < len(sources) <= 20, "source evidence required")
        for source in sources:
            require(isinstance(source, dict) and set(source) == {"path", "start_line", "end_line", "sha256"},
                    "invalid source anchor")
            path = source["path"]
            require(isinstance(path, str) and path in files and safe_path(path), "source not in frozen file inventory")
            start, end = source["start_line"], source["end_line"]
            lines = files[path].splitlines()
            require(type(start) is int and type(end) is int and 1 <= start <= end <= len(lines),
                    "source lines do not exist at material SHA")
            require(source["sha256"] == digest("\n".join(lines[start - 1:end]).encode()), "source evidence digest mismatch")
        controls = row["controls"]
        require(isinstance(controls, list) and len(controls) == 3, "positive, negative and regression controls required")
        require(all(isinstance(c, dict) and set(c) == {"kind", "test_case_id", "rationale"} for c in controls),
                "invalid test control")
        require({c["kind"] for c in controls} == {"positive", "negative", "regression"}, "test control kinds incomplete")
        require(len({c["test_case_id"] for c in controls}) == 3, "discriminating test cases must be distinct")
        for control in controls:
            require(control["test_case_id"] in passed_tests, "test was absent, failed or skipped at exact SHA")
            require(isinstance(control["rationale"], str) and len(control["rationale"].strip()) >= 25,
                    "test relevance rationale missing")


def _verify_declared_provenance(declared: dict, trusted: dict) -> None:
    """Check the operator's historical provenance record against the live proof.

    The declaration must name the same delivery and the same material tree;
    its head, intermediate commits and handoff may differ from the live proof
    only under a rebase that preserves the tree on the same base. The live
    proof is the authority for the current linear chain and the current
    artifact: a same-tree rebase is therefore tolerated here, while a
    different tree, fork point, repository, PR or issue still voids the
    declaration. The declared history must remain internally well-formed
    (commits ending at its own head, handoff with a well-formed digest); it
    is a historical record, not a substitute for the live chain.
    """
    require(isinstance(declared, dict) and set(declared) == set(trusted)
            and declared["type"] == PROVENANCE_TYPE
            and all(declared[k] == trusted[k] for k in
                    ("repository", "pull_request", "issue", "provenance_base_sha", "tree_sha")),
            "GitHub provenance was forged, truncated or altered")
    require(isinstance(declared["head_sha"], str) and SHA.fullmatch(declared["head_sha"]),
            "GitHub provenance was forged, truncated or altered")
    declared_commits = declared["commits"]
    require(isinstance(declared_commits, list) and len(declared_commits) > 0
            and all(isinstance(sha, str) and SHA.fullmatch(sha) for sha in declared_commits)
            and len(set(declared_commits)) == len(declared_commits)
            and declared_commits[-1] == declared["head_sha"],
            "GitHub provenance was forged, truncated or altered")
    declared_handoff = declared["handoff"]
    require(isinstance(declared_handoff, dict) and set(declared_handoff) == {"artifact_id", "digest"}
            and type(declared_handoff["artifact_id"]) is int and declared_handoff["artifact_id"] > 0
            and isinstance(declared_handoff["digest"], str)
            and declared_handoff["digest"].startswith("sha256:")
            and DIGEST.fullmatch(declared_handoff["digest"][len("sha256:"):]),
            "GitHub provenance was forged, truncated or altered")


def verify_implementation_provenance(implementation: dict, packet: dict, policy: dict) -> None:
    """Bind an operator declaration to immutable facts read by the trusted GitHub runner.

    GitHub proves the code history and signed-off handoff *objects*, not a lost
    ChatGPT conversation, the human reviewer's identity or actual separation.
    """
    require(policy.get("implementation_provenance") == {
        "mode": "enabled", "type": PROVENANCE_TYPE},
        "implementation provenance is not enabled by the trusted base")
    require(set(implementation) == {"type", "original_session_unavailable", "github"}
            and implementation.get("type") == PROVENANCE_TYPE
            and implementation.get("original_session_unavailable") is True,
            "explicit lost-session provenance declaration required")
    trusted = packet.get("implementation_provenance")
    require(isinstance(trusted, dict) and
            set(trusted) == {"type", "repository", "pull_request", "issue", "provenance_base_sha",
                             "head_sha", "tree_sha", "commits", "handoff"},
            "authenticated GitHub provenance is missing")
    identity = packet["identity"]
    require(trusted["type"] == PROVENANCE_TYPE
            and all(trusted[k] == identity[k] for k in
                    ("repository", "pull_request", "issue", "head_sha", "tree_sha"))
            and isinstance(trusted["provenance_base_sha"], str)
            and SHA.fullmatch(trusted["provenance_base_sha"]),
            "GitHub provenance belongs to another delivery")
    commits = trusted["commits"]
    require(isinstance(commits, list) and len(commits) > 0
            and all(isinstance(sha, str) and SHA.fullmatch(sha) for sha in commits)
            and len(set(commits)) == len(commits) and commits[-1] == identity["head_sha"],
            "unverified material commit inventory")
    handoff = trusted["handoff"]
    require(isinstance(handoff, dict) and set(handoff) == {"artifact_id", "digest"}
            and type(handoff["artifact_id"]) is int and handoff["artifact_id"] > 0
            and handoff["digest"] == packet["artifact_digest"]
            and handoff["artifact_id"] == packet["artifact_id"],
            "GitHub provenance handoff authentication mismatch")
    _verify_declared_provenance(implementation["github"], trusted)


def verify_workflow_change(block: object, packet: dict, files: dict[str, str]) -> None:
    """Bind an explicit workflow-diff review to the exact frozen evidence.

    The operator attests they reviewed the workflow diff: the block names the
    single changed workflow, the SHA-256 of its new bytes and the SHA-256 of
    the unified diff as frozen in the packet. The PR must be atomic (the
    workflow is the only changed file). Any mismatch voids the review.
    """
    require(isinstance(block, dict) and set(block) == {"path", "head_sha256", "diff_sha256"},
            "invalid explicit workflow-change review block")
    path = block["path"]
    require(isinstance(path, str) and safe_path(path) and path.startswith(".github/workflows/")
            and path.endswith(".yml"), "explicit workflow change must name a mandatory workflow")
    require(isinstance(block["head_sha256"], str) and DIGEST.fullmatch(block["head_sha256"])
            and isinstance(block["diff_sha256"], str) and DIGEST.fullmatch(block["diff_sha256"]),
            "explicit workflow-change digests required")
    require("head/" + path in files, "reviewed workflow is not in the frozen file inventory")
    require(block["head_sha256"] == digest(files["head/" + path].encode()),
            "reviewed workflow bytes differ from the frozen evidence")
    diffs = packet.get("diffs")
    require(isinstance(diffs, dict) and path in diffs,
            "reviewed workflow diff is not in the frozen evidence")
    require(block["diff_sha256"] == digest(diffs[path].encode()),
            "reviewed workflow diff differs from the frozen evidence")
    changed = {key.split("/", 1)[1] for key in files}
    require(changed == {path}, "explicit workflow change requires an atomic workflow-only PR")


def verify_review(comment: dict, packet: dict, policy: dict, files: dict[str, str],
                  passed_tests: set[str]) -> dict:
    """All factual inputs are collected independently by the trusted runner.

    The author's claim that sessions are separate remains an explicit declaration,
    not a machine-verifiable proof. Evidence bindings do not prove semantics alone.
    """
    validate_policy(policy)
    require(allowed(comment, policy), "unauthorized review author")
    require(type(comment.get("id")) is int and comment["id"] > 0, "GitHub comment identity missing")
    require(comment.get("created_at") == comment.get("updated_at"), "review was edited")
    body = comment.get("body")
    require(isinstance(body, str) and body.startswith(PREFIX), "review marker missing")
    report = strict_json(body[len(PREFIX):])
    require(set(report) == {"schema_version", "identity", "assurance", "acknowledgement", "sessions",
                           "conclusion", "blocking_findings", "limitations", "requirements"}
            or set(report) == {"schema_version", "identity", "assurance", "acknowledgement", "sessions",
                              "conclusion", "blocking_findings", "limitations", "requirements",
                              "workflow_change"},
            "unexpected or missing review fields")
    require(type(report["schema_version"]) is int and report["schema_version"] == 1, "unsupported review version")
    validate_identity(packet["identity"])
    validate_identity(report["identity"])
    review_identity_compatible(report, packet)
    require(report["assurance"] == ASSURANCE and report["acknowledgement"] == ACKNOWLEDGEMENT,
            "a session review must not claim independent cryptographic identity")
    sessions = report["sessions"]
    require(isinstance(sessions, dict) and set(sessions) == {"implementation", "audit", "separate_context_attested"},
            "session declarations missing")
    implementation, audit = sessions["implementation"], sessions["audit"]
    require(isinstance(audit, str) and 8 <= len(audit) <= 300
            and audit.strip() == audit, "real audit-session reference must be supplied by the operator")
    if isinstance(implementation, str):
        # v1 is untouched. A missing conversation does not authorize an invented
        # legacy reference; the operator must explicitly select the opt-in type.
        require(8 <= len(implementation) <= 300 and implementation.strip() == implementation,
                "session references must be supplied by the operator, not invented")
        require(implementation != audit, "separate review context must be explicitly attested")
    else:
        require(isinstance(implementation, dict), "invalid implementation session/provenance type")
        verify_implementation_provenance(implementation, packet, policy)
        # A GitHub object is not an audit conversation. The auditor's distinct
        # ChatGPT reference remains operator-supplied and cannot be authenticated here.
        parsed = urlsplit(audit)
        require(parsed.scheme == "https" and bool(parsed.netloc)
                and parsed.netloc.casefold() not in {"github.com", "api.github.com"}
                and bool(parsed.path.strip("/")) and not parsed.username and not parsed.password
                and not parsed.query and not parsed.fragment,
                "recovered implementation requires a distinct HTTPS audit context reference")
    require(sessions["separate_context_attested"] is True,
            "separate review context must be explicitly attested")
    require(report["conclusion"] == "approved", "review does not approve the candidate")
    require(report["blocking_findings"] == [] and report["limitations"] == [],
            "unresolved findings or material limitations")
    verify_requirements(report["requirements"], packet["requirements"], files, passed_tests)
    if "workflow_change" in report:
        verify_workflow_change(report["workflow_change"], packet, files)
    created = datetime.fromisoformat(comment["created_at"])
    require(created.tzinfo is not None, "review timestamp requires timezone")
    certified = datetime.fromisoformat(packet["certified_at"])
    require(certified.tzinfo is not None and created >= certified, "review predates certified evidence")
    receipt = {"schema_version": 1, "assurance": ASSURANCE, "identity": packet["identity"],
               "review_comment_id": comment["id"], "review_body_sha256": digest(body.encode()),
               "artifact_digest": packet["artifact_digest"], "technical_check_ids": packet["technical_check_ids"],
               "third_party_identity_proven": False, "session_separation": "operator-declared"}
    if "workflow_change" in report:
        receipt["workflow_change_sha256"] = digest(canonical(report["workflow_change"]))
    if isinstance(implementation, dict):
        receipt["implementation_provenance_type"] = PROVENANCE_TYPE
        receipt["implementation_provenance_sha256"] = digest(canonical(implementation))
    if "merge_preview_reconciliation" in packet:
        receipt["merge_preview_reconciliation"] = packet["merge_preview_reconciliation"]
        if "certified_handoff_preview_reconciliation" in packet:
            receipt["certified_handoff_preview_reconciliation"] = packet["certified_handoff_preview_reconciliation"]
        original_event_digest = packet.get("certification_event_sha256")
        require(isinstance(original_event_digest, str) and DIGEST.fullmatch(original_event_digest),
                "certified original event digest is missing or invalid")
        receipt["certification_event_sha256"] = original_event_digest
    receipt["fingerprint"] = digest(canonical(receipt))
    return receipt


def safe_path(path: str) -> bool:
    value = PurePosixPath(path)
    return (bool(path) and str(value) != "." and not value.is_absolute() and ".." not in value.parts
            and "\\" not in path and all(ord(c) >= 32 for c in path)
            and path in {value.as_posix(), value.as_posix() + "/"})
