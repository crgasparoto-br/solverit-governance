import copy
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.m2_sandbox import load_sandbox, write_local_manifest
from src.m2_transport import (
    ACTIONS_APP, ADMIN, ADMIN_ID, FILES, MANIFEST, OPERATOR_ID, PRODUCER, WORKFLOW,
    Context, admin_policy, digest, manifest_for, read_payload, verify_origin, verify_package,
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


if __name__ == "__main__":
    unittest.main()
