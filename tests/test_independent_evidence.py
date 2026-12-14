import base64
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import controller
from src.independent_evidence import (
    DecisionStore, EvidenceBlocked, IndependentCollector, authenticated_target, linked_issue, load_policy,
)


ROOT = Path(__file__).resolve().parents[1]


class GitHubObjects:
    """API boundary backed by Git blob object identities."""

    def __init__(self):
        self.repo = "crgasparoto-br/solverskills"
        self.base, self.head, self.preview = ("1" * 40, "2" * 40, "3" * 40)
        self.base_tree, self.head_tree, self.preview_tree = ("4" * 40, "5" * 40, "6" * 40)
        self.pr = {
            "number": 22, "state": "open", "draft": False, "body": "Refs #23",
            "changed_files": 2, "merge_commit_sha": self.preview,
            "base": {"ref": "main", "sha": self.base, "repo": {"full_name": self.repo}},
            "head": {"sha": self.head, "repo": {"full_name": self.repo}},
        }
        self.commits = {
            self.base: {"sha": self.base, "tree": {"sha": self.base_tree}},
            self.head: {"sha": self.head, "tree": {"sha": self.head_tree}},
            self.preview: {
                "sha": self.preview, "tree": {"sha": self.preview_tree},
                "parents": [{"sha": self.base, "url": "base"}, {"sha": self.head, "url": "head"}],
            },
        }
        self.blobs = {}
        self.trees = {
            self.base_tree: {"sha": self.base_tree, "truncated": False, "tree": []},
            self.head_tree: {"sha": self.head_tree, "truncated": False, "tree": []},
            self.preview_tree: {"sha": self.preview_tree, "truncated": False, "tree": []},
        }
        self.files = []
        for path in (".github/workflows/evidence.yml", "scripts/validator.py"):
            for tree, raw in (
                (self.base_tree, ("old " + path).encode()),
                (self.head_tree, ("new " + path).encode()),
            ):
                object_id = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                self.blobs[object_id] = {
                    "sha": object_id, "size": len(raw), "encoding": "base64",
                    "content": base64.b64encode(raw).decode(),
                }
                self.trees[tree]["tree"].append({
                    "path": path, "type": "blob", "sha": object_id, "size": len(raw),
                })
                if tree == self.head_tree:
                    self.files.append({"filename": path, "status": "modified", "sha": object_id, "changes": 2})

    def request(self, path, *, method="GET", data=None):
        if path.endswith("/pulls/22"):
            return copy.deepcopy(self.pr)
        if path.endswith("/issues/23"):
            return {"number": 23, "state": "open", "title": "Issue", "body": "Requirement"}
        if "/git/commits/" in path:
            return copy.deepcopy(self.commits[path.rsplit("/", 1)[-1]])
        if "/git/trees/" in path:
            return copy.deepcopy(self.trees[path.rsplit("/", 1)[-1].split("?")[0]])
        if "/git/blobs/" in path:
            return copy.deepcopy(self.blobs[path.rsplit("/", 1)[-1]])
        raise AssertionError(path)

    def pages(self, path, *, field=None):
        if path.endswith("/pulls/22/files"):
            return copy.deepcopy(self.files)
        raise AssertionError(path)


class IndependentEvidenceTests(unittest.TestCase):
    def test_policy_is_administrative_and_disables_authority_credentials_in_collection(self):
        policy = load_policy(ROOT / "policy/evidence-policy.json")
        self.assertEqual(policy["repository"], "crgasparoto-br/solverskills")
        self.assertEqual(
            policy["execution"],
            {"network": False, "credentials": False, "approval_token": False},
        )

    def test_adulterated_packet_is_not_accepted_as_a_decision(self):
        identity = {"head_sha": "a" * 40, "base_sha": "b" * 40}
        with tempfile.TemporaryDirectory() as directory:
            store = DecisionStore(Path(directory) / "decisions.json")
            store.record("pr-22", identity, "c" * 64, "d" * 64, "100")
            self.assertTrue(store.usable("pr-22", identity, "c" * 64, "d" * 64, authority_available=True))
            self.assertFalse(store.usable("pr-22", {**identity, "head_sha": "e" * 40}, "c" * 64, "d" * 64, authority_available=True))
            self.assertFalse(store.usable("pr-22", identity, "c" * 64, "f" * 64, authority_available=True))

    def test_revocation_and_authority_outage_make_old_green_decision_unusable(self):
        identity = {"head_sha": "a" * 40}
        with tempfile.TemporaryDirectory() as directory:
            store = DecisionStore(Path(directory) / "decisions.json")
            store.record("pr-22", identity, "c" * 64, "d" * 64, "100")
            store.revoke("pr-22", "controller failure")
            self.assertFalse(store.usable("pr-22", identity, "c" * 64, "d" * 64, authority_available=True))
            self.assertFalse(store.usable("pr-22", identity, "c" * 64, "d" * 64, authority_available=False))

    def test_malformed_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "decisions.json"
            path.write_text(json.dumps({"decisions": []}), encoding="utf-8")
            with self.assertRaises(EvidenceBlocked):
                DecisionStore(path).usable("pr-22", {}, "c" * 64, "d" * 64, authority_available=True)

    def test_product_workflow_and_validator_are_authenticated_as_data(self):
        policy = load_policy(ROOT / "policy/evidence-policy.json")
        api = GitHubObjects()
        identity, issue, files = authenticated_target(api, policy, 22)
        self.assertEqual(identity["merge_preview_sha"], api.preview)
        self.assertEqual(identity["tree_sha"], api.preview_tree)
        self.assertEqual(issue["number"], 23)
        self.assertEqual(len(files), 2)
        with self.assertRaisesRegex(EvidenceBlocked, "not implemented"):
            IndependentCollector(api, policy).collect(
                22, controller_sha="7" * 40, run_id="123", run_attempt=1
            )

    def test_authentication_handles_distinct_product_base_trees(self):
        policy = load_policy(ROOT / "policy/evidence-policy.json")
        first = GitHubObjects()
        second = GitHubObjects()
        old_base, old_tree = second.base, second.base_tree
        second.base, second.base_tree = "8" * 40, "9" * 40
        second.pr["base"]["sha"] = second.base
        second.commits[second.base] = {
            "sha": second.base, "tree": {"sha": second.base_tree}
        }
        second.commits[second.preview]["parents"][0]["sha"] = second.base
        second.trees[second.base_tree] = second.trees.pop(old_tree)
        second.trees[second.base_tree]["sha"] = second.base_tree
        raw = b"materially different old workflow"
        blob_sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        second.blobs[blob_sha] = {
            "sha": blob_sha, "size": len(raw), "encoding": "base64",
            "content": base64.b64encode(raw).decode(),
        }
        second.trees[second.base_tree]["tree"][0].update({"sha": blob_sha, "size": len(raw)})
        first_identity, _, _ = authenticated_target(first, policy, 22)
        second_identity, _, _ = authenticated_target(second, policy, 22)
        self.assertNotEqual(first_identity["base_sha"], second_identity["base_sha"])
        self.assertNotEqual(first_identity["base_tree_sha"], second_identity["base_tree_sha"])
        self.assertEqual(first_identity["head_sha"], second_identity["head_sha"])
        self.assertEqual(old_base, first_identity["base_sha"])

    def test_preview_parent_order_and_blob_content_are_verified(self):
        policy = load_policy(ROOT / "policy/evidence-policy.json")
        api = GitHubObjects()
        api.commits[api.preview]["parents"].reverse()
        with self.assertRaisesRegex(EvidenceBlocked, "preview parents"):
            authenticated_target(api, policy, 22)
        api = GitHubObjects()
        api.blobs[api.files[0]["sha"]]["content"] = base64.b64encode(b"tampered").decode()
        with self.assertRaisesRegex(EvidenceBlocked, "blob content"):
            authenticated_target(api, policy, 22)
        api = GitHubObjects()
        api.trees[api.head_tree]["truncated"] = True
        with self.assertRaisesRegex(EvidenceBlocked, "tree is incomplete"):
            authenticated_target(api, policy, 22)
        api = GitHubObjects()
        api.files[0]["sha"] = "0" * 40
        with self.assertRaisesRegex(EvidenceBlocked, "differs from Git trees"):
            authenticated_target(api, policy, 22)

    def test_source_limit_and_issue_references(self):
        policy = load_policy(ROOT / "policy/evidence-policy.json")
        self.assertEqual(linked_issue({"body": "Refs #23\nFixes #23"}, policy["issue_reference_pattern"]), 23)
        with self.assertRaises(EvidenceBlocked):
            linked_issue({"body": "Refs #23 and Refs #24"}, policy["issue_reference_pattern"])
        policy["max_source_bytes"] = 1
        with self.assertRaisesRegex(EvidenceBlocked, "byte limit"):
            authenticated_target(GitHubObjects(), policy, 22)

    def test_authority_preflight_cannot_enable_incomplete_runtime(self):
        with self.assertRaisesRegex(controller.Blocked, "product approval disabled"):
            controller.require_product_authority_ready()
        policy = controller.load_policy(ROOT / "policy/controller.json")
        with (
            patch.object(controller, "load_policy", return_value={**policy, "enabled": True, "app_id": 7001}),
            patch.object(controller, "parse_args") as args,
            patch.object(controller, "GitHub") as github,
            patch.dict("os.environ", {"APP_ID": "7001", "AUTHORITY_ENABLED": "true"}),
        ):
            args.return_value = unittest.mock.Mock(
                policy=ROOT / "policy/controller.json",
                event_name="workflow_dispatch", ref="refs/heads/main", actor_id="255721831",
                preflight=True, update_preflight=False, authorize_controller_update=False,
            )
            self.assertEqual(controller.main(), 2)
            github.assert_not_called()

    def test_review_selection_uses_operator_identity_not_entire_api_user(self):
        runtime = controller.TrustedRuntime(ROOT)
        runtime.bind(GitHubObjects())
        policy = json.loads((ROOT / "policy/session-review-policy.json").read_text())
        comment = {
            "id": 501, "body": controller.REVIEW_PREFIX + "{}",
            "user": {"id": 255721831, "login": "CrGasparoto-Br", "type": "User", "avatar_url": "x"},
        }
        self.assertEqual(runtime.session.latest_review([comment], policy, watermark=500), comment)
        self.assertEqual(runtime.session.latest_review([comment], policy, watermark=500), comment)
        with self.assertRaises(controller.Blocked):
            runtime.session.latest_review([comment], policy, watermark=501)
        self.assertEqual(
            runtime.session.review_snapshot(comment, "r/r", 22)["user"]["id"], 255721831
        )

    def test_substantive_review_binds_requirements_sources_and_executed_controls(self):
        policy = json.loads((ROOT / "policy/session-review-policy.json").read_text())
        source = "first line\nsecond line\n"
        files = {"head/scripts/validator.py": source}
        tests = {"positive", "negative", "regression"}
        packet = {
            "identity": {"head_sha": "a" * 40},
            "requirements": [{"candidate_key": "REQ-1"}],
            "sources": files,
            "passed_tests": sorted(tests),
        }
        packet["evidence_sha256"] = controller.sha256(controller.canonical(packet))
        requirement = {
            "candidate_key": "REQ-1",
            "analysis": "The requirement is supported by this exact frozen source and all listed controls.",
            "sources": [{
                "path": "head/scripts/validator.py", "start_line": 1, "end_line": 2,
                "sha256": controller.sha256(b"first line\nsecond line"),
            }],
            "controls": [{
                "kind": kind, "test_case_id": kind,
                "rationale": "This executed control checks the requirement.",
            } for kind in sorted(tests)],
        }
        report = {
            "schema_version": 1, "identity": packet["identity"],
            "assurance": "operator-attested-session-review",
            "acknowledgement": "separate-context-declared-not-cryptographically-proven",
            "sessions": {
                "implementation": "https://example.test/implementation",
                "audit": "https://example.test/audit",
                "separate_context_attested": True,
            },
            "conclusion": "approved", "blocking_findings": [], "limitations": [],
            "requirements": [requirement],
        }
        comment = {
            "id": 501, "body": controller.REVIEW_PREFIX + json.dumps(report),
            "created_at": "2026-01-01", "updated_at": "2026-01-01",
            "user": {"id": 255721831, "login": "crgasparoto-br", "type": "User"},
        }
        self.assertIn("fingerprint", controller.verify_substantive_review(comment, packet, policy, files, tests))
        for mutation in ("source", "test", "requirement", "digest", "finding", "identity"):
            altered_packet = copy.deepcopy(packet)
            altered_report = copy.deepcopy(report)
            if mutation == "source":
                altered_report["requirements"][0]["sources"][0]["sha256"] = "0" * 64
            elif mutation == "test":
                altered_report["requirements"][0]["controls"][0]["test_case_id"] = "not-run"
            elif mutation == "requirement":
                altered_report["requirements"] = []
            elif mutation == "digest":
                altered_packet["evidence_sha256"] = "0" * 64
            elif mutation == "finding":
                altered_report["blocking_findings"] = ["unresolved"]
            else:
                altered_report["identity"] = {"head_sha": "b" * 40}
            altered_comment = {**comment, "body": controller.REVIEW_PREFIX + json.dumps(altered_report)}
            with self.subTest(mutation=mutation), self.assertRaises(controller.Blocked):
                controller.verify_substantive_review(altered_comment, altered_packet, policy, files, tests)


if __name__ == "__main__":
    unittest.main()
