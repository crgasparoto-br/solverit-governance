"""M2-only evidence transport. This module cannot emit or authorize a check."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

from .controller import GitHub, load_policy as load_controller_policy
from .independent_evidence import authenticated_target, load_policy
from .m2_sandbox import load_sandbox
from .m2_wheelhouse import SANDBOX_SHA

ROOT = Path(__file__).resolve().parents[1]
ADMIN = "crgasparoto-br/solverit-governance"
ADMIN_ID = 1496352463
WORKFLOW = ".github/workflows/m2-evidence.yml"
PRODUCER = "M2 collect evidence"
OPERATOR_ID = 255721831
ACTIONS_APP = 15368
SHA = re.compile(r"[0-9a-f]{40}\Z")
MAX_FILE = 8 * 1024 * 1024
MAX_ZIP = 25 * 1024 * 1024
FILES = {"pytest-exact-head.xml", "pytest-exact-head.log",
         "main-test-containment.json", "local-material.json"}
MANIFEST = "administrative-evidence.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result

    def invalid(_value):
        raise ValueError("invalid JSON constant")

    value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    require(type(value) is dict, "expected JSON object")
    return value


def positive(value):
    require(type(value) is int and value > 0, "invalid positive integer")
    return value


def instant(value):
    require(isinstance(value, str), "missing GitHub timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "GitHub timestamp is not offset-aware")
    return result


@dataclass(frozen=True)
class Context:
    admin_sha: str
    run_id: int
    attempt: int
    pull_number: int

    def __post_init__(self):
        require(isinstance(self.admin_sha, str) and SHA.fullmatch(self.admin_sha),
                "invalid administrative SHA")
        for value in (self.run_id, self.attempt, self.pull_number):
            positive(value)

    @property
    def artifact_name(self):
        return f"m2-evidence-{self.run_id}-{self.attempt}-{self.pull_number}"

    def fields(self):
        return {"admin_repository": ADMIN, "admin_sha": self.admin_sha,
                "workflow": WORKFLOW, "run_id": self.run_id,
                "run_attempt": self.attempt, "pull_number": self.pull_number}


def live_context():
    env = os.environ
    require(env.get("GITHUB_REPOSITORY") == ADMIN
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_ACTOR_ID") == str(OPERATOR_ID)
            and env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA"),
            "untrusted administrative collection context")
    return Context(env["GITHUB_WORKFLOW_SHA"], int(env["GITHUB_RUN_ID"]),
                   int(env["GITHUB_RUN_ATTEMPT"]), int(env["PULL_NUMBER"]))


def admin_policy():
    controller = load_controller_policy(ROOT / "policy/controller.json")
    path = ROOT / controller["evidence_policy_path"]
    raw = path.read_bytes()
    require(digest(raw) == controller["evidence_policy_sha256"],
            "administrative evidence policy digest differs")
    policy = load_policy(path)
    sandbox = load_sandbox()
    commands = [sandbox.test_command(sandbox.TEST_TARGETS),
                sandbox.test_command(sandbox.EXTENDED_TEST_TARGETS)]
    require(policy["candidate_commands"] == commands,
            "administrative commands differ from the pinned sandbox")
    return policy, digest(raw)


def target(api, policy, context):
    identity, _issue, _files = authenticated_target(api, policy, context.pull_number)
    # Bound the complete material tree as well as the changed-source budget.
    tree = api.request(f"/repos/{policy['repository']}/git/trees/"
                       f"{identity['head_tree_sha']}?recursive=1")
    rows = tree.get("tree")
    require(tree.get("sha") == identity["head_tree_sha"]
            and tree.get("truncated") is False and isinstance(rows, list)
            and 0 < len(rows) <= 20000, "material tree inventory exceeds limits")
    sizes = [row.get("size") for row in rows if row.get("type") == "blob"]
    require(all(type(size) is int and 0 <= size <= 32 * 1024 * 1024 for size in sizes)
            and sum(sizes) <= 128 * 1024 * 1024
            and all(row.get("type") in {"blob", "tree"} for row in rows),
            "material tree bytes or types exceed limits")
    return identity


def lane(api, identity):
    sandbox = load_sandbox()
    return sandbox.authenticated_test_targets(
        identity["repository"], identity["head_sha"], api.request)


def file_bytes(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and 0 < info.st_size <= MAX_FILE, "evidence file is not bounded and ordinary")
    return path.read_bytes()


def read_payload(directory):
    require({p.name for p in directory.iterdir()} == FILES, "unexpected local evidence files")
    return {name: file_bytes(directory / name) for name in sorted(FILES)}


def test_counts(raw):
    require(b"\x00" not in raw and b"<!DOCTYPE" not in raw.upper()
            and b"<!ENTITY" not in raw.upper(), "unsafe JUnit XML")
    root = ElementTree.fromstring(raw)
    require(root.tag in {"testsuite", "testsuites"}, "unexpected JUnit root")
    cases = list(root.iter("testcase"))
    require(0 < len(cases) <= 100000, "no bounded test inventory")
    require(not any(case.find("failure") is not None or case.find("error") is not None
                    for case in cases), "JUnit records a failed test")
    skipped = sum(case.find("skipped") is not None for case in cases)
    require(len(cases) > skipped, "no successful test case recorded")
    return {"passed": len(cases) - skipped, "skipped": skipped}


def manifest_for(payload, identity, context, policy_digest, targets):
    require(set(payload) == FILES, "incomplete evidence payload")
    require(re.fullmatch(r"[0-9a-f]{64}", policy_digest), "invalid policy digest")
    require(all(isinstance(raw, bytes) and 0 < len(raw) <= MAX_FILE
                for raw in payload.values()), "evidence member exceeds limits")
    local = strict_json(payload["local-material.json"])
    expected_local = {"kind": "local-sandbox-not-authenticated",
                      "head_sha": identity["head_sha"], "tree_sha": identity["head_tree_sha"],
                      "receipt_sha256": digest(payload["main-test-containment.json"])}
    require(local == expected_local, "local receipt subject differs")
    sandbox = load_sandbox()
    with tempfile.TemporaryDirectory(prefix="m2-verify-") as directory:
        path = Path(directory)
        for name, raw in payload.items():
            (path / name).write_bytes(raw)
        sandbox.require_receipt(path, identity["head_sha"], targets=targets)
    counts = test_counts(payload["pytest-exact-head.xml"])
    return {"kind": "administrative-evidence-only", "schema_version": 1,
            **context.fields(), "identity": identity,
            "policy_sha256": policy_digest, "sandbox_git_blob": SANDBOX_SHA,
            "command": sandbox.test_command(targets), "test_counts": counts,
            "files": {name: digest(raw) for name, raw in sorted(payload.items())}}


def verify_package(raw, identity, context, policy_digest, targets):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_ZIP, "ZIP exceeds size limit")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        require(len(infos) == len(FILES) + 1
                and {info.filename for info in infos} == FILES | {MANIFEST},
                "ZIP inventory is not exact")
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            require(0 < info.file_size <= MAX_FILE and not info.is_dir()
                    and mode in {0, stat.S_IFREG}
                    and not info.flag_bits & 1
                    and info.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
                    "ZIP contains an unsupported member")
        payload = {name: archive.read(name) for name in FILES}
        recorded = strict_json(archive.read(MANIFEST))
    expected = manifest_for(payload, identity, context, policy_digest, targets)
    require(recorded == expected, "administrative manifest or evidence identity differs")
    return expected


def verify_origin(api, context, artifact_id, raw):
    positive(artifact_id)
    prefix = f"/repos/{ADMIN}"
    run = api.request(f"{prefix}/actions/runs/{context.run_id}")
    require(run.get("id") == context.run_id
            and run.get("run_attempt") == context.attempt
            and run.get("event") == "workflow_dispatch"
            and run.get("head_branch") == "main"
            and run.get("head_sha") == context.admin_sha
            and isinstance(run.get("path"), str) and run["path"].split("@", 1)[0] == WORKFLOW
            and (run.get("repository") or {}).get("id") == ADMIN_ID
            and (run.get("head_repository") or {}).get("id") == ADMIN_ID
            and (run.get("actor") or {}).get("id") == OPERATOR_ID
            and (run.get("triggering_actor") or {}).get("id") == OPERATOR_ID
            and (run.get("status") == "in_progress"
                 or (run.get("status") == "completed" and run.get("conclusion") == "success")),
            "workflow run origin or attempt differs")
    jobs = api.pages(f"{prefix}/actions/runs/{context.run_id}/attempts/{context.attempt}/jobs",
                     field="jobs")
    producers = [row for row in jobs if row.get("name") == PRODUCER]
    require(len(producers) == 1, "producer job is missing or ambiguous")
    job = producers[0]
    job_id = positive(job.get("id"))
    require(job.get("run_id") == context.run_id and job.get("head_sha") == context.admin_sha
            and job.get("status") == "completed" and job.get("conclusion") == "success",
            "producer job did not complete successfully")
    check_url = job.get("check_run_url")
    match = re.fullmatch(r"https://api\.github\.com/repos/" + re.escape(ADMIN)
                         + r"/check-runs/([1-9][0-9]*)", check_url or "")
    require(match is not None, "producer check URL is invalid")
    check = api.request(f"{prefix}/check-runs/{match.group(1)}")
    require(check.get("id") == int(match.group(1))
            and check.get("name") == PRODUCER and check.get("head_sha") == context.admin_sha
            and (check.get("app") or {}).get("id") == ACTIONS_APP
            and check.get("status") == "completed" and check.get("conclusion") == "success",
            "producer check is not authentic")
    candidates = [row for row in api.pages(f"{prefix}/actions/runs/{context.run_id}/artifacts",
                                           field="artifacts")
                  if row.get("name") == context.artifact_name]
    require(len(candidates) == 1 and candidates[0].get("id") == artifact_id,
            "artifact is not unique in the exact workflow run")
    artifact = api.request(f"{prefix}/actions/artifacts/{artifact_id}")
    expected_run = {"id": context.run_id, "repository_id": ADMIN_ID,
                    "head_repository_id": ADMIN_ID, "head_branch": "main",
                    "head_sha": context.admin_sha}
    require(artifact.get("id") == artifact_id and artifact.get("name") == context.artifact_name
            and artifact.get("expired") is False and artifact.get("workflow_run") == expected_run
            and artifact.get("digest") == "sha256:" + digest(raw)
            and artifact.get("size_in_bytes") == len(raw)
            and all(artifact.get(key) == candidates[0].get(key)
                    for key in ("id", "name", "digest", "size_in_bytes", "created_at", "expired"))
            and instant(job["started_at"]) <= instant(artifact["created_at"])
                <= instant(job["completed_at"]),
            "artifact origin, attempt window, size or digest differs")
    return {"run_id": context.run_id, "run_attempt": context.attempt, "job_id": job_id,
            "check_id": int(match.group(1)), "artifact_id": artifact_id,
            "archive_sha256": digest(raw)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("target", "seal", "verify"))
    parser.add_argument("--target-file", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--artifact-id", type=int)
    args = parser.parse_args()
    context = live_context()
    api = GitHub(os.environ.get("GH_TOKEN", ""))
    policy, policy_digest = admin_policy()
    identity = target(api, policy, context)
    if args.phase == "target":
        require(args.target_file is not None, "target file is required")
        with args.target_file.open("x", encoding="utf-8") as stream:
            json.dump(identity, stream, sort_keys=True)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write(f"head={identity['head_sha']}\ntree={identity['head_tree_sha']}\n")
    elif args.phase == "seal":
        require(args.target_file is not None and args.evidence is not None,
                "target and evidence paths are required")
        require(strict_json(file_bytes(args.target_file)) == identity,
                "target changed during collection")
        manifest = manifest_for(read_payload(args.evidence), identity, context,
                                policy_digest, lane(api, identity))
        with (args.evidence / MANIFEST).open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, sort_keys=True)
    else:
        require(args.archive is not None and args.artifact_id is not None,
                "archive path and artifact ID are required")
        info = args.archive.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size <= MAX_ZIP, "archive is not a bounded ordinary file")
        raw = args.archive.read_bytes()
        origin = verify_origin(api, context, args.artifact_id, raw)
        manifest = verify_package(raw, identity, context, policy_digest, lane(api, identity))
        require(target(api, policy, context) == identity, "target changed during consumption")
        require(verify_origin(api, context, args.artifact_id, raw) == origin,
                "artifact origin changed during consumption")
        print(json.dumps({"state": "EVIDENCE_ONLY", "identity": identity,
                          "test_counts": manifest["test_counts"], "origin": origin}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
