import base64
import copy
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.m3_review import PREFIX, VERIFIER_JOB, collect_input, load_pinned, operator_policy, verify_live
from src.m2_wheelhouse import git_blob_sha
from src.m2_sandbox import load_sandbox, write_local_manifest
from src.m2_transport import (
    ACTIONS_APP, ADMIN, ADMIN_ID, FILES, MANIFEST, OPERATOR_ID, PRODUCER, WORKFLOW,
    Context, admin_policy, digest, manifest_for, read_payload, target, verify_origin, verify_package,
)


class FixtureApi:
    def __init__(self, context, raw):
        self.context = context
        self.prefix = f"/repos/{ADMIN}"
        self.run = {"id": context.run_id, "run_attempt": context.attempt,
                    "event": "workflow_dispatch", "head_branch": "main",
                    "head_sha": context.admin_sha, "path": WORKFLOW,
                    "repository": {"id": ADMIN_ID}, "head_repository": {"id": ADMIN_ID},
                    "actor": {"id": OPERATOR_ID}, "triggering_actor": {"id": OPERATOR_ID},
                    "status": "in_progress"}
        self.job = {"id": 20, "run_id": context.run_id, "name": PRODUCER,
                    "head_sha": context.admin_sha, "status": "completed", "conclusion": "success",
                    "started_at": "2026-12-14T12:00:00Z", "completed_at": "2026-12-14T12:05:00Z",
                    "check_run_url": f"https://api.github.com{self.prefix}/check-runs/30"}
        self.check = {"id": 30, "name": PRODUCER, "head_sha": context.admin_sha,
                      "app": {"id": ACTIONS_APP}, "status": "completed", "conclusion": "success"}
        self.artifact = {"id": 40, "name": context.artifact_name, "expired": False,
                         "digest": "sha256:" + digest(raw), "size_in_bytes": len(raw),
                         "created_at": "2026-12-14T12:04:00Z",
                         "workflow_run": {"id": context.run_id, "repository_id": ADMIN_ID,
                                          "head_repository_id": ADMIN_ID, "head_branch": "main",
                                          "head_sha": context.admin_sha}}

    def request(self, path):
        return copy.deepcopy({
            f"{self.prefix}/actions/runs/{self.context.run_id}": self.run,
            f"{self.prefix}/check-runs/30": self.check,
            f"{self.prefix}/actions/artifacts/40": self.artifact,
        }[path])

    def pages(self, path, *, field):
        if path == (f"{self.prefix}/actions/runs/{self.context.run_id}/attempts/"
                    f"{self.context.attempt}/jobs") and field == "jobs":
            return [copy.deepcopy(self.job)]
        if path == f"{self.prefix}/actions/runs/{self.context.run_id}/artifacts" and field == "artifacts":
            return [copy.deepcopy(self.artifact)]
        raise AssertionError(path)


def archive(payload, manifest):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as output:
        for name, raw in payload.items():
            output.writestr(name, raw)
        output.writestr(MANIFEST, json.dumps(manifest, sort_keys=True))
    return buffer.getvalue()


class M2TransportTests(unittest.TestCase):
    def setUp(self):
        self.context = Context("a" * 40, 10, 2, 22)
        self.identity = {"repository": "crgasparoto-br/solverskills",
                         "pull_request": 22, "issue": 23, "base_sha": "b" * 40,
                         "head_sha": "c" * 40, "merge_preview_sha": "d" * 40,
                         "head_tree_sha": "e" * 40, "tree_sha": "e" * 40}
        self.policy_digest = "f" * 64
        sandbox = load_sandbox()
        self.targets = sandbox.TEST_TARGETS
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / sandbox.LOG).write_bytes(b"one test passed")
            (path / sandbox.XML).write_bytes(
                b'<testsuite><testcase classname="tests.example" name="test_ok"/></testsuite>')
            (path / "main-test-containment.json").write_text(
                json.dumps(sandbox.receipt(path, self.identity["head_sha"], targets=self.targets),
                           sort_keys=True))
            write_local_manifest(path, self.identity["head_sha"], self.identity["head_tree_sha"])
            self.payload = read_payload(path)
        self.manifest = manifest_for(self.payload, self.identity, self.context,
                                     self.policy_digest, self.targets)

    def test_administrative_commands_match_the_pinned_sandbox(self):
        policy, policy_digest = admin_policy()
        self.assertEqual(len(policy["candidate_commands"]), 2)
        self.assertEqual(len(policy_digest), 64)

    def test_real_receipt_and_bounded_zip_roundtrip(self):
        raw = archive(self.payload, self.manifest)
        result = verify_package(raw, self.identity, self.context, self.policy_digest, self.targets)
        self.assertEqual(result, self.manifest)
        self.assertEqual(result["kind"], "administrative-evidence-only")
        self.assertEqual(result["test_counts"], {"passed": 1, "skipped": 0})

    def test_tampering_missing_file_and_wrong_identity_rejected(self):
        for payload, manifest, identity in (
            ({**self.payload, "pytest-exact-head.log": b"changed"}, self.manifest, self.identity),
            ({key: val for key, val in self.payload.items() if key != "local-material.json"},
             self.manifest, self.identity),
            (self.payload, self.manifest, {**self.identity, "base_sha": "9" * 40}),
            (self.payload, {**self.manifest, "run_attempt": 9}, self.identity),
            ({**self.payload, "../extra": b"x"}, self.manifest, self.identity),
        ):
            with self.subTest(payload=set(payload), identity=identity):
                with self.assertRaises(ValueError):
                    verify_package(archive(payload, manifest), identity, self.context,
                                   self.policy_digest, self.targets)

    def test_exact_run_attempt_job_app_and_digest_are_authenticated(self):
        raw = archive(self.payload, self.manifest)
        api = FixtureApi(self.context, raw)
        origin = verify_origin(api, self.context, 40, raw)
        self.assertEqual(origin["job_id"], 20)
        self.assertEqual(origin["archive_sha256"], digest(raw))
        for section, field, value in (
            ("run", "run_attempt", 3),
            ("run", "head_branch", "other"),
            ("run", "path", ".github/workflows/other.yml"),
            ("job", "conclusion", "failure"),
            ("check", "app", {"id": 42}),
            ("artifact", "digest", "sha256:" + "0" * 64),
            ("artifact", "created_at", "2026-12-14T11:59:00Z"),
            ("artifact", "expired", True),
        ):
            bad = FixtureApi(self.context, raw)
            getattr(bad, section)[field] = value
            with self.subTest(section=section, field=field):
                with self.assertRaises(ValueError):
                    verify_origin(bad, self.context, 40, raw)

    def test_no_test_cases_cannot_be_sealed_even_with_a_matching_receipt(self):
        sandbox = load_sandbox()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name in FILES:
                (path / name).write_bytes(self.payload[name])
            (path / sandbox.XML).write_bytes(b"<testsuite/>")
            (path / "main-test-containment.json").write_text(
                json.dumps(sandbox.receipt(path, self.identity["head_sha"], targets=self.targets),
                           sort_keys=True))
            (path / "local-material.json").unlink()
            write_local_manifest(path, self.identity["head_sha"], self.identity["head_tree_sha"])
            with self.assertRaisesRegex(ValueError, "test inventory"):
                manifest_for(read_payload(path), self.identity, self.context,
                             self.policy_digest, self.targets)



class M3FixtureApi(FixtureApi):
    """Only external REST responses are simulated; all packet/validators are real."""

    def __init__(self, context):
        super().__init__(context, b"pending")
        self.run.update(status="completed", conclusion="success")
        self.consumer = {**self.job, "id": 21, "name": VERIFIER_JOB,
                         "started_at": "2026-12-14T12:05:01Z",
                         "completed_at": "2026-12-14T12:06:00Z",
                         "check_run_url": f"https://api.github.com{self.prefix}/check-runs/31"}
        self.consumer_check = {**self.check, "id": 31, "name": VERIFIER_JOB}
        self.product = "/repos/crgasparoto-br/solverskills"
        self.owner = {"id": OPERATOR_ID, "login": "crgasparoto-br", "type": "User"}
        self.base_sha, self.head_sha, self.preview_sha = "b" * 40, "c" * 40, "d" * 40
        self.base_tree, self.head_tree = "e" * 40, "f" * 40
        self.issue = {"number": 23, "title": "Fixture", "state": "open",
                      "body": "## Acceptance criteria\n- [ ] Must validate exact material."}
        self.pr = {"number": 22, "state": "open", "draft": False,
                   "body": "Refs #23", "changed_files": 1, "merge_commit_sha": self.preview_sha,
                   "base": {"ref": "main", "sha": self.base_sha,
                            "repo": {"full_name": self.product.removeprefix("/repos/")}},
                   "head": {"sha": self.head_sha,
                            "repo": {"full_name": self.product.removeprefix("/repos/")}}}
        self.before, self.after = b"old\n", b"new\n"
        self.blobs = {}
        self.trees = {}
        for tree, raw in ((self.base_tree, self.before), (self.head_tree, self.after)):
            sha = git_blob_sha(raw)
            self.blobs[sha] = {"sha": sha, "encoding": "base64", "size": len(raw),
                               "content": base64.b64encode(raw).decode("ascii")}
            self.trees[tree] = {"sha": tree, "truncated": False,
                                "tree": [{"path": "src/check.py", "type": "blob", "mode": "100644",
                                          "sha": sha, "size": len(raw)}]}
        self.files = [{"filename": "src/check.py", "sha": git_blob_sha(self.after),
                       "status": "modified", "changes": 2}]
        self.comments = []
        self.recovery_commits = None
        self.extra_jobs = []
        self.extra_artifacts = []

    def configure_recovery(self, commits, changed_files):
        """Expand the simulated external material, before sealing the M2 ZIP."""
        self.recovery_commits = [f"{index + 100:040x}" for index in range(commits - 1)] + [self.head_sha]
        self.pr.update(commits=commits, changed_files=changed_files)
        for index in range(1, changed_files):
            path = f"src/check{index}.py"
            before, after = f"old-{index}\n".encode(), f"new-{index}\n".encode()
            for tree, raw in ((self.base_tree, before), (self.head_tree, after)):
                sha = git_blob_sha(raw)
                self.blobs[sha] = {"sha": sha, "encoding": "base64", "size": len(raw),
                                   "content": base64.b64encode(raw).decode("ascii")}
                self.trees[tree]["tree"].append({"path": path, "type": "blob", "mode": "100644",
                                                  "sha": sha, "size": len(raw)})
            self.files.append({"filename": path, "sha": git_blob_sha(after),
                               "status": "modified", "changes": 2})
        # A tests subtree costs the third lane-read request even if the optional
        # M1 pair is absent; simulate that worst single-page read shape.
        for tree in self.trees.values():
            tree["tree"].append({"path": "tests", "type": "tree", "mode": "040000", "sha": "2" * 40})

    def request(self, path):
        if path == f"{self.prefix}/check-runs/31":
            return copy.deepcopy(self.consumer_check)
        if path.startswith(self.product):
            suffix = path.removeprefix(self.product)
            if suffix == "":
                return {"owner": copy.deepcopy(self.owner)}
            if suffix == "/pulls/22":
                return copy.deepcopy(self.pr)
            if suffix == "/issues/23":
                return copy.deepcopy(self.issue)
            if suffix.startswith("/issues/comments/"):
                comment_id = int(suffix.rsplit("/", 1)[1])
                return copy.deepcopy(next(row for row in self.comments if row["id"] == comment_id))
            if suffix.startswith("/git/commits/"):
                sha = suffix.rsplit("/", 1)[1]
                if sha == self.preview_sha:
                    return {"sha": sha, "tree": {"sha": self.head_tree},
                            "parents": [{"sha": self.base_sha}, {"sha": self.head_sha}]}
                if self.recovery_commits is not None:
                    if sha == self.base_sha:
                        return {"sha": sha, "tree": {"sha": self.base_tree}, "parents": []}
                    index = self.recovery_commits.index(sha)
                    parent = self.base_sha if index == 0 else self.recovery_commits[index - 1]
                    return {"sha": sha, "tree": {"sha": self.head_tree if sha == self.head_sha
                                                 else self.base_tree}, "parents": [{"sha": parent}]}
                return {"sha": sha, "tree": {"sha": {self.base_sha: self.base_tree,
                                                     self.head_sha: self.head_tree}[sha]}}
            if suffix.startswith("/git/trees/"):
                sha = suffix.rsplit("/", 1)[1].split("?", 1)[0]
                if "recursive=1" in suffix:
                    return copy.deepcopy(self.trees[sha])
                if self.recovery_commits is not None and sha == "2" * 40:
                    return {"sha": sha, "truncated": False, "tree": []}
                entries = [{"path": "src", "mode": "040000", "type": "tree", "sha": "1" * 40}]
                if self.recovery_commits is not None:
                    entries.append({"path": "tests", "mode": "040000", "type": "tree", "sha": "2" * 40})
                return {"sha": sha, "truncated": False, "tree": entries}
            if suffix.startswith("/git/blobs/"):
                return copy.deepcopy(self.blobs[suffix.rsplit("/", 1)[1]])
            raise AssertionError(path)
        return super().request(path)

    def pages(self, path, *, field=None):
        if path == f"{self.product}/pulls/22/files":
            return copy.deepcopy(self.files)
        if path == f"{self.product}/pulls/22/commits" and self.recovery_commits is not None:
            return [{"sha": sha} for sha in self.recovery_commits]
        if path == f"{self.product}/issues/22/comments":
            return copy.deepcopy(self.comments)
        result = super().pages(path, field=field)
        if field == "jobs":
            result.append(copy.deepcopy(self.consumer))
            result.extend(copy.deepcopy(self.extra_jobs))
        if field == "artifacts":
            result.extend(copy.deepcopy(self.extra_artifacts))
        return result


class M3IntegratedTransportTests(unittest.TestCase):
    def setUp(self):
        self.build_transport()

    def build_transport(self, recovered_shape=None):
        self.context = Context("a" * 40, 10, 2, 22)
        self.api = M3FixtureApi(self.context)
        if recovered_shape is not None:
            self.api.configure_recovery(*recovered_shape)
        policy, policy_digest = admin_policy()
        self.identity = target(self.api, policy, self.context)
        sandbox = load_sandbox()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / sandbox.LOG).write_bytes(b"three tests passed")
            (path / sandbox.XML).write_bytes(
                b'<testsuite><testcase classname="suite" name="positive"/>'
                b'<testcase classname="suite" name="negative"/>'
                b'<testcase classname="suite" name="regression"/></testsuite>')
            (path / "main-test-containment.json").write_text(
                json.dumps(sandbox.receipt(path, self.identity["head_sha"],
                                           targets=sandbox.TEST_TARGETS), sort_keys=True))
            write_local_manifest(path, self.identity["head_sha"], self.identity["head_tree_sha"])
            payload = read_payload(path)
        manifest = manifest_for(payload, self.identity, self.context,
                                policy_digest, sandbox.TEST_TARGETS)
        self.raw = archive(payload, manifest)
        self.api.artifact.update(digest="sha256:" + digest(self.raw), size_in_bytes=len(self.raw))

    def make_review(self, review_input):
        validator = load_pinned("session_review.py")
        report = {"schema_version": 1, "identity": review_input["packet"]["identity"],
                  "assurance": validator.ASSURANCE, "acknowledgement": validator.ACKNOWLEDGEMENT,
                  "sessions": {"implementation": "fixture-implementation", "audit": "fixture-audit",
                               "separate_context_attested": True},
                  "conclusion": "approved", "blocking_findings": [], "limitations": [],
                  "requirements": [{"candidate_key": row["candidate_key"],
                                    "analysis": "Synthetic requirement-specific semantic analysis for the fixture.",
                                    "sources": [{"path": "head/src/check.py", "start_line": 1,
                                                 "end_line": 1, "sha256": digest(b"new")}],
                                    "controls": [{"kind": kind, "test_case_id": "suite::" + kind,
                                                  "rationale": "Synthetic distinct control rationale for fixture."}
                                                 for kind in ("positive", "negative", "regression")]}
                                   for row in review_input["packet"]["requirements"]]}
        envelope = {"schema_version": 1, "evidence": review_input["evidence"], "report": report}
        return {"id": 50, "body": PREFIX + json.dumps(envelope), "user": dict(self.api.owner),
                "created_at": "2026-12-14T12:07:00Z", "updated_at": "2026-12-14T12:07:00Z",
                "url": f"https://api.github.com{self.api.product}/issues/comments/50",
                "issue_url": f"https://api.github.com{self.api.product}/issues/22"}

    def test_completed_m2_zip_to_substantive_current_review(self):
        review_input = collect_input(self.api, self.context, 40, self.raw)
        self.assertEqual(review_input["sources"]["head/src/check.py"], "new\n")
        self.assertEqual(set(review_input["passed_tests"]),
                         {"suite::positive", "suite::negative", "suite::regression"})
        self.assertEqual(review_input["evidence"]["consumer_job_id"], 21)
        self.api.comments = [self.make_review(review_input)]
        policy, _ = operator_policy()
        receipt = verify_live(self.api, review_input, policy, 50)
        self.assertEqual(receipt["kind"], "REVIEW_VALIDATED_NOT_AUTHORIZATION")
        self.api.comments = []
        with self.assertRaises(ValueError):
            verify_live(self.api, review_input, policy, 50)

    def test_consumer_failure_or_stale_issue_blocks_preparation(self):
        self.api.consumer["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            collect_input(self.api, self.context, 40, self.raw)
        self.api.consumer["conclusion"] = "success"
        self.api.issue["body"] += "\n- [ ] Must validate another requirement."
        with self.assertRaises(ValueError):
            collect_input(self.api, self.context, 40, self.raw)

    def test_owner_change_blocks_review_even_with_valid_operator_comment(self):
        review_input = collect_input(self.api, self.context, 40, self.raw)
        self.api.comments = [self.make_review(review_input)]
        self.api.owner = {"id": 999, "login": "different", "type": "User"}
        policy, _ = operator_policy()
        with self.assertRaisesRegex(ValueError, "authorized repository owner"):
            verify_live(self.api, review_input, policy, 50)


if __name__ == "__main__":
    unittest.main()
