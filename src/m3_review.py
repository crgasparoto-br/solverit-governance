"""M3: validate a later operator review of M2 evidence, never authorize integration."""
from __future__ import annotations

import argparse
import base64
import difflib
import io
import json
import os
import stat
import subprocess
import tempfile
import types
import zipfile
from pathlib import Path

from .controller import GitHub, load_policy as load_controller_policy
from .independent_evidence import _tree_blobs, authenticated_target
from .m2_transport import (
    ACTIONS_APP, ADMIN, MAX_ZIP, ROOT, SHA, Context,
    admin_policy, digest, instant, lane, live_context, positive, require,
    strict_json, target, verify_origin, verify_package,
)
from .m2_wheelhouse import git_blob_sha

VENDOR = ROOT / "vendor/m3"
PINS = {
    "session_review.py": "a34eae7036caa7f93452ea2478509f7b38f0b5b8",
    "specification.py": "d5a7bd5c66a244bf8822df004fdc426419022957",
    "build_test_candidate_index.py": "9b167ce458433fe756ac36f0239aa6d8f68805f4",
}
PREFIX = "SOLVERIT_ADMIN_REVIEW_V1\n"
VERIFIER_JOB = "M2 verify evidence only"
# Recovery is deliberately narrower than ordinary textual review. At the
# worst supported shape (one commit, four changed files), one-page REST
# fixtures exercise the full M4 integration within the unchanged 600-request
# reader budget. No guarantee is made for extra pages, latency, or scans;
# the real shared request/deadline limits remain authoritative.
MAX_PROVENANCE_COMMITS = 4
MAX_PROVENANCE_CHANGED_FILES = 4
IDENTITY_KEYS = (
    "repository", "pull_request", "issue", "base_ref", "base_sha",
    "head_sha", "tree_sha", "merge_preview_sha", "issue_sha256",
)


def load_pinned(name):
    path = VENDOR / name
    require(name in PINS and path.is_file() and not path.is_symlink(),
            "missing administrative validator")
    raw = path.read_bytes()
    require(git_blob_sha(raw) == PINS[name], "administrative validator blob differs")
    module = types.ModuleType("m3_" + path.stem)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def operator_policy():
    config = load_controller_policy(ROOT / "policy/controller.json")
    path = ROOT / config["operator_policy_path"]
    raw = path.read_bytes()
    require(digest(raw) == config["operator_policy_sha256"], "operator policy digest differs")
    policy = strict_json(raw)
    load_pinned("session_review.py").validate_policy(policy)
    return policy, digest(raw)


def requirements(repository, issue):
    require(type(issue.get("number")) is int and isinstance(issue.get("body"), str)
            and len(issue["body"].encode()) <= 1024 * 1024, "invalid issue body")
    spec = load_pinned("specification.py")
    with tempfile.TemporaryDirectory(prefix="m3-spec-") as directory:
        root = Path(directory)
        body = issue["body"].encode()
        (root / "issue.txt").write_bytes(body)
        sid = f"SRC-ISSUE-{issue['number']}"
        snapshot = {"schema_version": 1, "repository": repository, "issue": issue["number"],
                    "primary_source_id": sid, "sources": [{"id": sid, "kind": "issue-body",
                        "textual": True, "path": "issue.txt", "sha256": digest(body)}]}
        (root / "snapshot.json").write_text(json.dumps(snapshot), encoding="utf-8")
        errors = []
        _, _, rows = spec.extract_candidates(root / "snapshot.json", errors)
        require(not errors and bool(rows), "canonical obligation extraction failed")
        return rows


def blob_text(api, repo, row, remaining):
    size = row["size"]
    require(type(size) is int and 0 <= size <= remaining
            and row.get("mode") in {"100644", "100755"},
            "changed source exceeds budget or is not ordinary text")
    blob = api.request(f"/repos/{repo}/git/blobs/{row['sha']}")
    require(blob.get("sha") == row["sha"] and blob.get("size") == size
            and blob.get("encoding") == "base64"
            and isinstance(blob.get("content"), str), "source blob metadata differs")
    raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    require(len(raw) == size and git_blob_sha(raw) == row["sha"], "source blob bytes differ")
    return raw.decode("utf-8"), size


def freeze_sources(api, identity, rows, maximum):
    repo = identity["repository"]
    base = _tree_blobs(api, repo, identity["base_tree_sha"])
    head = _tree_blobs(api, repo, identity["head_tree_sha"])
    validator = load_pinned("session_review.py")
    files, diffs = {}, {}
    remaining = maximum
    for row in rows:
        path, previous, status = row["filename"], row["previous_filename"], row["status"]
        require(status in {"added", "removed", "modified", "renamed"}
                and validator.safe_path(path) and validator.safe_path(previous),
                "unsupported changed-file shape")
        before, after = "", ""
        if status != "added":
            require(previous in base, "base source missing")
            before, size = blob_text(api, repo, base[previous], remaining)
            remaining -= size
            files["base/" + previous] = before
        if status != "removed":
            require(path in head, "head source missing")
            after, size = blob_text(api, repo, head[path], remaining)
            remaining -= size
            files["head/" + path] = after
        diffs[path] = "".join(difflib.unified_diff(
            before.splitlines(keepends=True), after.splitlines(keepends=True),
            fromfile="base/" + previous, tofile="head/" + path))
    require(bool(files), "no frozen sources")
    return files, diffs


def completed_m2(api, context, artifact_id, raw):
    origin = verify_origin(api, context, artifact_id, raw)
    prefix = f"/repos/{ADMIN}"
    run = api.request(f"{prefix}/actions/runs/{context.run_id}")
    require(run.get("id") == context.run_id and run.get("run_attempt") == context.attempt
            and run.get("head_sha") == context.admin_sha and run.get("status") == "completed"
            and run.get("conclusion") == "success", "M2 run has not completed successfully")
    jobs = api.pages(f"{prefix}/actions/runs/{context.run_id}/attempts/{context.attempt}/jobs",
                     field="jobs")
    matches = [job for job in jobs if job.get("name") == VERIFIER_JOB]
    require(len(matches) == 1, "M2 consumer job is missing or ambiguous")
    job = matches[0]
    job_id = positive(job.get("id"))
    require(job.get("run_id") == context.run_id and job.get("head_sha") == context.admin_sha
            and job.get("status") == "completed" and job.get("conclusion") == "success",
            "M2 consumer job was not successful")
    url = job.get("check_run_url")
    check_prefix = f"https://api.github.com{prefix}/check-runs/"
    require(isinstance(url, str) and url.startswith(check_prefix)
            and url[len(check_prefix):].isascii() and url[len(check_prefix):].isdigit(),
            "M2 consumer check identity is missing")
    check_id = positive(int(url[len(check_prefix):]))
    check = api.request(f"{prefix}/check-runs/{check_id}")
    require(check.get("id") == check_id and check.get("name") == VERIFIER_JOB
            and check.get("head_sha") == context.admin_sha
            and (check.get("app") or {}).get("id") == ACTIONS_APP
            and check.get("status") == "completed" and check.get("conclusion") == "success",
            "M2 consumer check is not authentic")
    artifact = api.request(f"{prefix}/actions/artifacts/{artifact_id}")
    require(instant(artifact["created_at"]) <= instant(job["started_at"])
            <= instant(job["completed_at"]), "M2 verification time is inconsistent")
    return {**origin, "consumer_job_id": job_id, "consumer_check_id": check_id,
            "certified_at": job["completed_at"]}


def test_ids(raw, identity):
    # The caller has already validated the archive and bounded JUnit XML via M2.
    indexer = load_pinned("build_test_candidate_index.py")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        xml = archive.read("pytest-exact-head.xml")
    with tempfile.TemporaryDirectory(prefix="m3-junit-") as directory:
        path = Path(directory) / "pytest-exact-head.xml"
        path.write_bytes(xml)
        index = indexer.collect(path, identity["head_sha"])
        passed = indexer.passed_case_ids(index)
    require(bool(passed), "no unique passed case IDs")
    return sorted(passed)


def build_input(identity, issue, files, diffs, passed, origin, context, evidence_policy_sha, operator_sha):
    review_identity = {key: identity[key] for key in IDENTITY_KEYS}
    review_identity["policy_sha256"] = operator_sha
    validator = load_pinned("session_review.py")
    validator.validate_identity(review_identity)
    obligation_rows = requirements(identity["repository"], issue)
    evidence = {**context.fields(), **origin, "evidence_policy_sha256": evidence_policy_sha,
                "operator_policy_sha256": operator_sha}
    packet = {"identity": review_identity, "requirements": obligation_rows,
              "certified_at": origin["certified_at"],
              "artifact_id": origin["artifact_id"],
              "artifact_digest": "sha256:" + origin["archive_sha256"],
              "technical_check_ids": [origin["check_id"], origin["consumer_check_id"]],
              "diffs": diffs}
    return {"kind": "M3_REVIEW_INPUT_NOT_AUTHORIZATION", "evidence": evidence,
            "packet": packet, "sources": files, "passed_tests": passed}


def collect_input(api, context, artifact_id, raw):
    policy, evidence_sha = admin_policy()
    _, operator_sha = operator_policy()
    identity = target(api, policy, context)
    origin = completed_m2(api, context, artifact_id, raw)
    manifest = verify_package(raw, identity, context, evidence_sha, lane(api, identity))
    current, issue, rows = authenticated_target(api, policy, context.pull_number)
    require(identity == current and manifest["identity"] == current, "material changed")
    files, diffs = freeze_sources(api, identity, rows, policy["max_source_bytes"])
    passed = test_ids(raw, identity)
    require(len(passed) == manifest["test_counts"]["passed"], "test count differs from index")
    result = build_input(identity, issue, files, diffs, passed, origin, context, evidence_sha, operator_sha)
    require(target(api, policy, context) == identity
            and completed_m2(api, context, artifact_id, raw) == origin,
            "target or evidence changed during review preparation")
    return result


def provenance_enabled(policy, validator):
    return policy.get("implementation_provenance") == {
        "mode": "enabled", "type": validator.PROVENANCE_TYPE}


def authenticated_implementation_provenance(api, review_input, policy):
    """Recover Git history, never a lost conversation or third-party identity.

    The caller reconstructs review_input through authenticated M2/M3 collection.
    Only the current exact-base linear route is supported: no fork-point,
    historical rebase, comment-supplied commits, or preview/tree substitution.
    """
    validator = load_pinned("session_review.py")
    validator.validate_policy(policy)
    require(provenance_enabled(policy, validator), "implementation provenance is disabled")
    packet = review_input["packet"]
    identity = packet["identity"]
    validator.validate_identity(identity)
    repo, pull = identity["repository"], identity["pull_request"]
    base, head = identity["base_sha"], identity["head_sha"]
    preview, tree = identity["merge_preview_sha"], identity["tree_sha"]
    evidence = review_input["evidence"]
    artifact = positive(packet["artifact_id"])
    require(type(evidence.get("pull_number")) is int and evidence["pull_number"] == pull
            and type(evidence.get("artifact_id")) is int and evidence["artifact_id"] == artifact
            and isinstance(evidence.get("archive_sha256"), str)
            and validator.DIGEST.fullmatch(evidence["archive_sha256"])
            and packet["artifact_digest"] == "sha256:" + evidence["archive_sha256"],
            "implementation provenance does not bind exact M2 evidence")
    require(identity["base_ref"] == "main" and len({base, head, preview}) == 3,
            "implementation provenance requires distinct current base, HEAD and preview")
    prefix = f"/repos/{repo}"

    def snapshot():
        row = api.request(f"{prefix}/pulls/{pull}")
        require(type(row) is dict, "implementation provenance PR is malformed")
        left, right = row.get("base"), row.get("head")
        require(type(left) is dict and type(right) is dict
                and type(left.get("repo")) is dict and type(right.get("repo")) is dict,
                "implementation provenance PR repositories are malformed")
        count = row.get("commits")
        changed = row.get("changed_files")
        require(type(row.get("number")) is int and row["number"] == pull
                and row.get("state") == "open" and row.get("draft") is False
                and left["repo"].get("full_name") == repo
                and right["repo"].get("full_name") == repo
                and left.get("ref") == identity["base_ref"]
                and left.get("sha") == base and right.get("sha") == head
                and row.get("merge_commit_sha") == preview
                and type(count) is int and 1 <= count <= MAX_PROVENANCE_COMMITS
                and type(changed) is int and 1 <= changed <= MAX_PROVENANCE_CHANGED_FILES
                and type(packet.get("diffs")) is dict and changed == len(packet["diffs"])
                and (changed < MAX_PROVENANCE_CHANGED_FILES or count == 1),
                "implementation provenance identity or supported material shape differs")
        return count

    def inventory(count):
        rows = api.pages(f"{prefix}/pulls/{pull}/commits")
        require(type(rows) is list and len(rows) == count
                and all(type(row) is dict and isinstance(row.get("sha"), str)
                        and SHA.fullmatch(row["sha"]) for row in rows),
                "implementation provenance commit inventory is incomplete or malformed")
        commits = [row["sha"] for row in rows]
        require(len(set(commits)) == count and base not in commits
                and preview not in commits and commits[-1] == head,
                "implementation provenance commit inventory differs from exact HEAD")
        return commits

    def read_commit(sha, expected_parents=None):
        row = api.request(f"{prefix}/git/commits/{sha}")
        require(type(row) is dict and row.get("sha") == sha
                and type(row.get("tree")) is dict
                and isinstance(row["tree"].get("sha"), str)
                and SHA.fullmatch(row["tree"]["sha"])
                and type(row.get("parents")) is list
                and all(type(parent) is dict and isinstance(parent.get("sha"), str)
                        and SHA.fullmatch(parent["sha"]) for parent in row["parents"]),
                "implementation provenance Git commit object differs")
        parents = [parent["sha"] for parent in row["parents"]]
        if expected_parents is not None:
            require(parents == expected_parents,
                    "implementation provenance is not the exact linear material chain")
        return row["tree"]["sha"]

    count = snapshot()
    commits = inventory(count)
    read_commit(base)
    parent = base
    for sha in commits:
        material_tree = read_commit(sha, [parent])
        parent = sha
    require(material_tree == tree and read_commit(preview, [base, head]) == tree,
            "implementation provenance HEAD and preview trees differ")
    require(snapshot() == count and inventory(count) == commits,
            "implementation provenance changed during collection")
    return {"type": validator.PROVENANCE_TYPE, "repository": repo,
            "pull_request": pull, "issue": identity["issue"],
            "provenance_base_sha": base, "head_sha": head, "tree_sha": tree,
            "commits": commits,
            "handoff": {"artifact_id": artifact, "digest": packet["artifact_digest"]}}


def with_provenance(api, review_input, policy):
    # Do not trust a previously prepared packet or the operator's declaration.
    proof = authenticated_implementation_provenance(api, review_input, policy)
    return {**review_input, "packet": {**review_input["packet"],
                                        "implementation_provenance": proof}}


def prepare_provenance(api, review_input, policy):
    """Optional evidence for prepare; ordinary textual sessions remain usable.

    A failed recovery leaves no proof. Verification of a recovered declaration
    never falls back to the textual route.
    """
    packet = {key: value for key, value in review_input["packet"].items()
              if key != "implementation_provenance"}
    clean = {**review_input, "packet": packet}
    if not provenance_enabled(policy, load_pinned("session_review.py")):
        return clean
    try:
        return with_provenance(api, clean, policy)
    except (ValueError, OSError, subprocess.SubprocessError):
        print("Implementation provenance unavailable; recovered review cannot be verified.")
        return clean


def recovered_review(comment, validator):
    body = comment["body"]
    require(body.startswith(PREFIX) and len(body.encode()) <= validator.MAX_BODY,
            "bounded M3 review envelope required")
    envelope = strict_json(body[len(PREFIX):])
    report = envelope.get("report")
    require(type(report) is dict and type(report.get("sessions")) is dict,
            "session declarations missing")
    implementation = report["sessions"].get("implementation")
    require(isinstance(implementation, (str, dict)), "real implementation context or provenance required")
    return isinstance(implementation, dict)


def select_current(comments, policy, comment_id):
    validator = load_pinned("session_review.py")
    positive(comment_id)
    candidates = [row for row in comments if validator.allowed(row, policy)
                  and isinstance(row.get("body"), str)
                  and row["body"].startswith((PREFIX, validator.PREFIX))]
    require(bool(candidates) and all(type(row.get("id")) is int and row["id"] > 0
                                      for row in candidates), "no current operator review")
    require(len({row["id"] for row in candidates}) == len(candidates), "duplicate review ID")
    selected = max(candidates, key=lambda row: row["id"])
    require(selected["id"] == comment_id and selected["body"].startswith(PREFIX),
            "selected review is absent or superseded; no fallback")
    require(selected.get("created_at") == selected.get("updated_at"),
            "selected review was edited or revoked")
    return selected


def verify_comment(comment, review_input, policy):
    validator = load_pinned("session_review.py")
    packet = review_input["packet"]
    identity = packet["identity"]
    snapshot = validator.review_snapshot(comment, identity["repository"], identity["pull_request"])
    require(snapshot["url"].startswith("https://api.github.com/")
            and snapshot["issue_url"].startswith("https://api.github.com/"),
            "review origin is not the GitHub API")
    body = comment["body"]
    require(body.startswith(PREFIX) and len(body.encode()) <= validator.MAX_BODY,
            "bounded M3 review envelope required")
    envelope = strict_json(body[len(PREFIX):])
    require(set(envelope) == {"schema_version", "evidence", "report"}
            and type(envelope["schema_version"]) is int and envelope["schema_version"] == 1
            and validator.canonical(envelope["evidence"]) == validator.canonical(review_input["evidence"])
            and isinstance(envelope["report"], dict), "review does not bind exact M2 evidence")
    report = envelope["report"]
    require(validator.canonical(report.get("identity")) == validator.canonical(identity),
            "review identity is stale")
    sessions = report.get("sessions")
    require(type(sessions) is dict, "session declarations missing")
    implementation = sessions.get("implementation")
    require(isinstance(implementation, (str, dict)), "real implementation context or provenance required")
    if isinstance(implementation, dict):
        proof = packet.get("implementation_provenance")
        # The pinned validator supports some historical rebases. M3 retains its
        # stricter exact identity contract and requires the entire live proof.
        require(type(proof) is dict and type(implementation.get("github")) is dict
                and validator.canonical(implementation["github"]) == validator.canonical(proof),
                "recovered implementation does not match authenticated exact Git provenance")
    require(instant(comment["created_at"]) > instant(packet["certified_at"]),
            "review must be later than certified M2 evidence")
    adapted = {**comment, "body": validator.PREFIX + validator.canonical(report).decode("utf-8")}
    receipt = validator.verify_review(adapted, packet, policy, review_input["sources"],
                                      set(review_input["passed_tests"]))
    return {"kind": "REVIEW_VALIDATED_NOT_AUTHORIZATION",
            "review_comment_id": comment["id"], "review_body_sha256": digest(body.encode()),
            "validator_fingerprint": receipt["fingerprint"], "evidence": review_input["evidence"],
            "third_party_identity_proven": False, "historical_revocation_proven": False}


def verify_live(api, review_input, policy, comment_id):
    identity = review_input["packet"]["identity"]
    repo, pr = identity["repository"], identity["pull_request"]
    prefix = f"/repos/{repo}"
    validator = load_pinned("session_review.py")
    comments = api.pages(f"{prefix}/issues/{pr}/comments")
    selected = select_current(comments, policy, comment_id)
    owner = api.request(prefix).get("owner") or {}
    user = selected.get("user") or {}
    require(owner.get("type") == "User" and user.get("type") == "User"
            and owner.get("id") == user.get("id") and owner.get("login") == user.get("login"),
            "review operator is no longer the authorized repository owner")
    recovered = recovered_review(selected, validator)
    # A bounded M4 operation may not switch from textual to recovered
    # review after the capacity admission probe.
    if recovered and getattr(api, "capacity_depth", 0):
        require(getattr(api, "recovered_admitted", False),
                "recovered review requires prior M4 capacity admission")
    verified_input = with_provenance(api, review_input, policy) if recovered else review_input
    receipt = verify_comment(selected, verified_input, policy)
    original = validator.review_snapshot(selected, repo, pr)
    if recovered:
        require(with_provenance(api, review_input, policy) == verified_input,
                "implementation provenance changed during review verification")
    # Keep the exact comment and latest-inventory readback AFTER all additional
    # provenance reads, not before them. This is an observation, not an atomic
    # GitHub transaction; later edits or supersession can still race the caller.
    latest = api.request(f"{prefix}/issues/comments/{comment_id}")
    again = select_current(api.pages(f"{prefix}/issues/{pr}/comments"), policy, comment_id)
    require(validator.review_snapshot(latest, repo, pr) == original
            and validator.review_snapshot(again, repo, pr) == original,
            "review changed or was deleted during verification")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "verify"))
    parser.add_argument("--evidence-run", type=int, required=True)
    parser.add_argument("--evidence-attempt", type=int, required=True)
    parser.add_argument("--artifact-id", type=int, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--review-comment-id", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    current = live_context()
    source = Context(current.admin_sha, args.evidence_run, args.evidence_attempt, current.pull_number)
    require(source.run_id != current.run_id, "M3 requires an earlier M2 run")
    info = args.archive.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and 0 < info.st_size <= MAX_ZIP, "M2 archive is not a bounded ordinary file")
    raw = args.archive.read_bytes()
    api = GitHub(os.environ.get("GH_TOKEN", ""))
    review_input = collect_input(api, source, args.artifact_id, raw)
    if args.mode == "prepare":
        require(args.output is not None and args.review_comment_id == 0, "invalid prepare inputs")
        policy, _ = operator_policy()
        prepared = prepare_provenance(api, review_input, policy)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(prepared, stream, ensure_ascii=False, sort_keys=True)
        print("M3 review input created; no approval or attestation emitted.")
    else:
        require(args.output is None, "verification does not publish review content")
        policy, _ = operator_policy()
        receipt = verify_live(api, review_input, policy, args.review_comment_id)
        require(collect_input(api, source, args.artifact_id, raw) == review_input,
                "review input changed before completion")
        require(verify_live(api, review_input, policy, args.review_comment_id) == receipt,
                "operator review changed before completion")
        print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
