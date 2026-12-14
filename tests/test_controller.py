import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import controller

ROOT = Path(__file__).resolve().parents[1]
POLICY = controller.load_policy(ROOT / "policy/controller.json")
OPERATOR_POLICY = json.loads((ROOT / "policy/session-review-policy.json").read_text(encoding="utf-8"))
REPOSITORY = "crgasparoto-br/solverskills"
BASE = "1" * 40
HEAD = "2" * 40
PREVIEW = "3" * 40
TREE = "4" * 40
POLICY_DIGEST = POLICY["operator_policy_sha256"]
TEST_APP_ID = 7001


def identity(**overrides):
    value = {
        "repository": REPOSITORY,
        "pull_request": 22,
        "issue": 23,
        "base_ref": "main",
        "base_sha": BASE,
        "head_sha": HEAD,
        "tree_sha": TREE,
        "merge_preview_sha": PREVIEW,
        "issue_sha256": "5" * 64,
        "policy_sha256": POLICY_DIGEST,
    }
    value.update(overrides)
    return value


def pr(**overrides):
    value = {
        "number": 22,
        "state": "open",
        "draft": False,
        "base": {"ref": "main", "sha": BASE, "repo": {"full_name": REPOSITORY}},
        "head": {"sha": HEAD, "repo": {"full_name": REPOSITORY}},
        "merge_commit_sha": PREVIEW,
    }
    value.update(overrides)
    return value


def operator_comment(target=None, *, author_id=255721831, user_type="User", updated=None, sessions=None):
    review_identity = target or identity()
    report = {
        "schema_version": 1,
        "identity": review_identity,
        "assurance": "operator-attested-session-review",
        "acknowledgement": "separate-context-declared-not-cryptographically-proven",
        "sessions": sessions or {
            "implementation": "https://example.test/implementation-context",
            "audit": "https://example.test/separate-audit-context",
            "separate_context_attested": True,
        },
        "conclusion": "approved",
        "blocking_findings": [],
        "limitations": [],
        "requirements": [],
    }
    body = controller.REVIEW_PREFIX + json.dumps(report, sort_keys=True)
    return {
        "id": 501,
        "body": body,
        "created_at": "2026-12-14T12:00:00Z",
        "updated_at": updated or "2026-12-14T12:00:00Z",
        "user": {"id": author_id, "login": "crgasparoto-br", "type": user_type},
    }


class FakeApi:
    def __init__(self, checks=None, post_mode="normal", patch_mode="normal", app_id=7001):
        self.checks = list(checks or [])
        self.post_mode = post_mode
        self.patch_mode = patch_mode
        self.app_id = app_id
        self.post_count = 0
        self.last_conclusion = None

    def pages(self, _path, *, field=None):
        return list(self.checks)

    def request(self, path, *, method="GET", data=None):
        if method == "POST":
            self.post_count += 1
            row = {
                "id": 901,
                "name": data["name"],
                "app": {"id": self.app_id},
                "head_sha": data["head_sha"],
                "external_id": data["external_id"],
                "status": "in_progress",
                "conclusion": None,
                "output": {},
            }
            if self.post_mode != "uncertain-without-write":
                self.checks.append(row)
            if self.post_mode.startswith("uncertain"):
                raise OSError("simulated lost create response")
            return dict(row)
        if method == "PATCH":
            row = next(item for item in self.checks if path.endswith(f"/{item['id']}"))
            row.update(data)
            row["conclusion"] = data["conclusion"]
            row["status"] = data["status"]
            self.last_conclusion = row["conclusion"]
            if self.patch_mode == "uncertain":
                raise OSError("simulated lost update response")
            return dict(row)
        if method == "GET":
            return dict(next(item for item in self.checks if path.endswith(f"/{item['id']}")))
        raise AssertionError(f"unexpected API method {method}")


class FakeAdminApi(FakeApi):
    def __init__(self):
        super().__init__(app_id=TEST_APP_ID)
        self.comments = []
        self.pr_reads = 0
        self.mutate_on_final_pr_read = False
        self.pull = {
            "number": 7,
            "state": "open",
            "draft": False,
            "changed_files": 1,
            "base": {
                "ref": "main",
                "sha": BASE,
                "repo": {"full_name": controller.UPDATE_REPOSITORY},
            },
            "head": {
                "sha": HEAD,
                "repo": {"full_name": controller.UPDATE_REPOSITORY},
            },
        }

    def pages(self, path, *, field=None):
        if "/pulls/7/files" in path:
            return [{
                "filename": "src/controller.py",
                "status": "modified",
                "sha": "a" * 40,
                "changes": 2,
            }]
        if "/issues/7/comments" in path:
            return list(self.comments)
        return super().pages(path, field=field)

    def request(self, path, *, method="GET", data=None):
        if path.endswith("/pulls/7") and method == "GET":
            self.pr_reads += 1
            result = json.loads(json.dumps(self.pull))
            if self.mutate_on_final_pr_read and self.pr_reads >= 3:
                result["head"]["sha"] = "9" * 40
            return result
        if path.endswith(f"/git/commits/{BASE}") and method == "GET":
            return {"sha": BASE, "tree": {"sha": TREE}}
        if path.endswith(f"/git/commits/{HEAD}") and method == "GET":
            return {"sha": HEAD, "tree": {"sha": "6" * 40}}
        if path.endswith(f"/git/commits/{'9' * 40}") and method == "GET":
            return {"sha": "9" * 40, "tree": {"sha": "7" * 40}}
        if path.endswith("/issues/comments/501") and method == "GET":
            return self.comments[0]
        return super().request(path, method=method, data=data)


class ControllerPolicyTests(unittest.TestCase):
    def test_controller_is_inactive_by_default(self):
        self.assertFalse(POLICY["enabled"])
        self.assertIsNone(POLICY["app_id"])
        self.assertFalse(controller.activation_allowed(POLICY, "true", "7001"))

    def test_only_main_and_authorized_manual_dispatch_can_use_credentials(self):
        controller.validate_run_context(
            event_name="workflow_dispatch", ref="refs/heads/main", actor_id="255721831"
        )
        controller.validate_run_context(event_name="schedule", ref="refs/heads/main", actor_id="1")
        for event, ref, actor in (
            ("workflow_dispatch", "refs/heads/feature", "255721831"),
            ("workflow_dispatch", "refs/heads/main", "42"),
            ("pull_request", "refs/heads/main", "255721831"),
        ):
            with self.subTest(event=event, ref=ref, actor=actor):
                with self.assertRaises(controller.Blocked):
                    controller.validate_run_context(event_name=event, ref=ref, actor_id=actor)

    def test_activation_requires_policy_and_environment_to_match_app_id(self):
        active = dict(POLICY, enabled=True, app_id=7001)
        self.assertTrue(controller.activation_allowed(active, "true", "7001"))
        self.assertFalse(controller.activation_allowed(active, "false", "7001"))
        self.assertFalse(controller.activation_allowed(active, "true", "7002"))
        self.assertFalse(controller.activation_allowed(POLICY, "true", "7001"))

    def test_update_preflight_requires_separate_opt_in_before_token_creation(self):
        command = [
            sys.executable, "src/controller.py", "--update-preflight",
            "--controller-update-pr-number", "7",
            "--event-name", "workflow_dispatch", "--ref", "refs/heads/main",
            "--actor-id", "255721831", "--explicitly-authorized", "true",
        ]
        for enabled, app_id, authorized, expected in (
            ("", "7001", "true", 2),
            ("false", "7001", "true", 2),
            ("true", "", "true", 2),
            ("true", "0", "true", 2),
            ("true", "7001", "false", 2),
            ("true", "7001", "true", 0),
        ):
            with self.subTest(enabled=enabled, app_id=app_id, authorized=authorized):
                env = {
                    **os.environ,
                    "CONTROLLER_UPDATES_ENABLED": enabled,
                    "APP_ID": app_id,
                }
                args = command[:-1] + [authorized]
                result = subprocess.run(
                    args, cwd=ROOT, env=env, text=True, capture_output=True, check=False
                )
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_update_authorization_refuses_missing_opt_in_before_api_access(self):
        command = [
            sys.executable, "src/controller.py", "--authorize-controller-update",
            "--controller-update-pr-number", "7",
            "--event-name", "workflow_dispatch", "--ref", "refs/heads/main",
            "--actor-id", "255721831", "--explicitly-authorized", "true",
        ]
        env = {
            **os.environ,
            "CONTROLLER_UPDATES_ENABLED": "",
            "APP_ID": "7001",
            "APP_INSTALLATION_TOKEN": "",
        }
        result = subprocess.run(
            command, cwd=ROOT, env=env, text=True, capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("controller updates are inactive", result.stderr)

    def test_product_execution_rechecks_external_activation_before_api_access(self):
        args = SimpleNamespace(
            policy=ROOT / "policy/controller.json",
            event_name="workflow_dispatch",
            ref="refs/heads/main",
            actor_id="255721831",
            preflight=False,
            update_preflight=False,
            authorize_controller_update=False,
            controller_update_pr_number=0,
            trusted_root=ROOT,
        )
        policy = dict(POLICY, enabled=True, app_id=7001)
        with (
            patch.object(controller, "parse_args", return_value=args),
            patch.object(controller, "load_policy", return_value=policy),
            patch.object(controller, "GitHub") as github,
            patch.dict(os.environ, {"APP_ID": "7001", "AUTHORITY_ENABLED": "false"}),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            self.assertEqual(controller.main(), 2)
        github.assert_not_called()
        self.assertIn("controller is inactive", stderr.getvalue())

    def test_target_binds_same_repository_and_main_base(self):
        self.assertEqual(controller.validate_candidate(pr(), 23, REPOSITORY)["head_sha"], HEAD)
        wrong_base = pr(base={"ref": "develop", "sha": BASE, "repo": {"full_name": REPOSITORY}})
        foreign_head = pr(head={"sha": HEAD, "repo": {"full_name": "other/repo"}})
        for candidate in (wrong_base, foreign_head):
            with self.subTest(candidate=candidate):
                with self.assertRaises(controller.Blocked):
                    controller.validate_candidate(candidate, 23, REPOSITORY)
        with self.assertRaises(controller.Blocked):
            controller.validate_candidate(pr(), 23, REPOSITORY, expected_pull_number=21)

    def test_draft_closed_and_invalid_identity_are_blocked(self):
        for candidate in (pr(state="closed"), pr(draft=True), pr(merge_commit_sha=None)):
            with self.subTest(candidate=candidate):
                with self.assertRaises(controller.Blocked):
                    controller.validate_candidate(candidate, 23, REPOSITORY)

    def test_operator_review_requires_real_operator_and_distinct_context(self):
        comment = operator_comment()
        report = controller.validate_operator_comment(
            comment, identity=identity(), controller_policy=POLICY,
            operator_policy=OPERATOR_POLICY, watermark=0,
        )
        self.assertEqual(report["conclusion"], "approved")

        invalid_sessions = {
            "implementation": "https://example.test/implementation-context",
            "audit": "https://example.test/separate-audit-context",
            "separate_context_attested": False,
        }
        cases = (
            operator_comment(author_id=999),
            operator_comment(user_type="Bot"),
            operator_comment(updated="2026-12-14T12:01:00Z"),
            operator_comment(sessions=invalid_sessions),
            operator_comment(target=identity(head_sha="6" * 40)),
            {**comment, "id": 499},
            {**comment, "body": "ordinary text"},
        )
        for candidate in cases:
            with self.subTest(comment=candidate):
                with self.assertRaises(controller.Blocked):
                    controller.validate_operator_comment(
                        candidate, identity=identity(), controller_policy=POLICY,
                        operator_policy=OPERATOR_POLICY, watermark=500 if candidate.get("id") == 499 else 0,
                    )

    def test_external_operator_policy_can_authorize_a_different_product_base_policy(self):
        product_identity = identity(policy_sha256="f" * 64)
        report = controller.validate_operator_comment(
            operator_comment(target=product_identity),
            identity=product_identity,
            controller_policy=POLICY,
            operator_policy=OPERATOR_POLICY,
            watermark=0,
        )
        self.assertEqual(report["identity"]["policy_sha256"], "f" * 64)
        self.assertNotEqual(
            report["identity"]["policy_sha256"],
            POLICY["operator_policy_sha256"],
        )

    def test_prior_exact_app_check_preserves_revocation_watermark(self):
        checks = [
            {
                "name": controller.CHECK_NAME,
                "app": {"id": 7001},
                "head_sha": HEAD,
                "output": {"text": json.dumps({"review_comment_id": 88, "minimum_comment_id": 90})},
            },
            {
                "name": controller.LEGACY_CHECK_NAME,
                "app": {"id": controller.LEGACY_CHECK_APP_ID},
                "head_sha": HEAD,
                "output": {"text": json.dumps({"review_comment_id": 119, "minimum_comment_id": 120})},
            },
            {
                "name": controller.CHECK_NAME,
                "app": {"id": 42},
                "head_sha": HEAD,
                "output": {"text": json.dumps({"review_comment_id": 1000})},
            },
            {
                "name": controller.LEGACY_CHECK_NAME,
                "app": {"id": 42},
                "head_sha": HEAD,
                "output": {"text": json.dumps({"review_comment_id": 2000})},
            },
        ]
        self.assertEqual(controller.prior_review_watermark(checks, app_id=7001, head_sha=HEAD), 120)
        with self.assertRaises(controller.Blocked):
            controller.validate_operator_comment(
                operator_comment(), identity=identity(), controller_policy=POLICY,
                operator_policy=OPERATOR_POLICY, watermark=501,
            )

    def test_policy_and_controller_versions_are_bound_to_check_identity(self):
        common = {
            "identity": identity(),
            "policy_sha": "a" * 64,
            "controller_sha": "b" * 40,
            "run_id": "100",
            "run_attempt": 1,
        }
        base_id = controller.approval_external_id(**common)
        self.assertNotEqual(base_id, controller.approval_external_id(**{**common, "policy_sha": "c" * 64}))
        self.assertNotEqual(base_id, controller.approval_external_id(**{**common, "controller_sha": "d" * 40}))
        self.assertNotEqual(base_id, controller.approval_external_id(**{**common, "identity": identity(head_sha="9" * 40)}))

    def test_preview_reconciliation_preserves_exact_candidate_and_reviewed_preview(self):
        certified = "6" * 40
        packet = {
            "identity": identity(merge_preview_sha=certified),
            "merge_preview_reconciliation": {"certified_sha": certified},
        }

        def authenticated_reconcile(_packet, live_identity):
            return {
                "certified_sha": certified,
                "current_sha": live_identity["merge_preview_sha"],
                "mode": "equivalent-ordered-parents-and-tree",
                "tree_sha": TREE,
            }

        proof = controller.validate_packet_preview(identity(), packet, authenticated_reconcile)
        self.assertEqual(proof["certified_sha"], certified)
        self.assertEqual(proof["current_sha"], PREVIEW)

        changed_base = identity(base_sha="7" * 40)
        with self.assertRaises(controller.Blocked):
            controller.validate_packet_preview(changed_base, packet, authenticated_reconcile)

        def stale_preview_proof(_packet, _live_identity):
            return {"certified_sha": certified, "current_sha": "8" * 40}

        with self.assertRaises(controller.Blocked):
            controller.validate_packet_preview(identity(), packet, stale_preview_proof)

    def test_evidence_digest_commits_to_preview_reconciliation(self):
        packet = {
            "identity": identity(),
            "artifact_digest": "a" * 64,
            "technical_check_ids": [1, 2],
            "technical_evidence_origin": "github-actions",
            "passed_tests": ["positive", "negative"],
            "merge_preview_reconciliation": {"certified_sha": PREVIEW, "current_sha": PREVIEW},
        }
        digest = controller.evidence_digest(packet)
        packet["merge_preview_reconciliation"] = {"certified_sha": "6" * 40, "current_sha": PREVIEW}
        self.assertNotEqual(digest, controller.evidence_digest(packet))

    def test_homonymous_check_from_another_app_is_not_trusted(self):
        check = {"name": controller.CHECK_NAME, "app": {"id": 42}, "head_sha": HEAD, "external_id": "e" * 64}
        self.assertFalse(controller.check_origin_matches(
            check, app_id=7001, head_sha=HEAD, external_id="e" * 64
        ))
        api = FakeApi(checks=[check])
        with self.assertRaises(controller.Blocked):
            controller.ensure_pending_check(
                api, repository=REPOSITORY, head_sha=HEAD, app_id=7001,
                external_id="e" * 64, details_url="https://example.test/run/1",
            )
        self.assertEqual(api.post_count, 0)

    def test_uncertain_create_is_reconciled_once_without_blind_retry(self):
        api = FakeApi(post_mode="uncertain-after-write")
        identity = controller.ensure_pending_check(
            api, repository=REPOSITORY, head_sha=HEAD, app_id=7001,
            external_id="e" * 64, details_url="https://example.test/run/1",
        )
        self.assertEqual(identity.check_id, 901)
        self.assertEqual(api.post_count, 1)

    def test_uncertain_create_without_readback_fails_closed(self):
        api = FakeApi(post_mode="uncertain-without-write")
        with self.assertRaises(controller.Blocked):
            controller.ensure_pending_check(
                api, repository=REPOSITORY, head_sha=HEAD, app_id=7001,
                external_id="e" * 64, details_url="https://example.test/run/1",
            )
        self.assertEqual(api.post_count, 1)

    def test_ambiguous_checks_and_bad_watermarks_fail_closed(self):
        duplicate = {
            "id": 9,
            "name": controller.CHECK_NAME,
            "app": {"id": 7001},
            "head_sha": HEAD,
            "external_id": "e" * 64,
            "status": "in_progress",
            "conclusion": None,
        }
        api = FakeApi(checks=[duplicate, dict(duplicate, id=10)])
        with self.assertRaises(controller.Blocked):
            controller.ensure_pending_check(
                api, repository=REPOSITORY, head_sha=HEAD, app_id=7001,
                external_id="e" * 64, details_url="https://example.test/run/1",
            )
        with self.assertRaises(controller.Blocked):
            controller.prior_review_watermark(
                [{"name": controller.CHECK_NAME, "app": {"id": 7001}, "head_sha": HEAD,
                  "output": {"text": '{"review_comment_id": "bad"}'}}],
                app_id=7001, head_sha=HEAD,
            )

    def test_terminal_check_acknowledgement_is_read_back(self):
        api = FakeApi(post_mode="normal", patch_mode="uncertain")
        check = controller.ensure_pending_check(
            api, repository=REPOSITORY, head_sha=HEAD, app_id=7001,
            external_id="e" * 64, details_url="https://example.test/run/1",
        )
        controller.finish_check(
            api, check, repository=REPOSITORY, app_id=7001, conclusion="failure",
            receipt={"minimum_comment_id": 0}, details_url="https://example.test/run/1",
        )
        self.assertEqual(api.last_conclusion, "failure")

    def test_bounded_reconciliation_refuses_overflow_and_duplicate_targets(self):
        self.assertEqual(controller.select_pull_numbers([{"number": 2}, {"number": 5}], 2), [2, 5])
        with self.assertRaises(controller.Blocked):
            controller.select_pull_numbers([{"number": 2}, {"number": 5}], 1)
        with self.assertRaises(controller.Blocked):
            controller.select_pull_numbers([{"number": 2}, {"number": 2}], 2)

    def test_candidate_collector_failure_publishes_failure_not_approval(self):
        class FakeVerifier:
            @staticmethod
            def linked_issue(_pr):
                return 23

            @staticmethod
            def target(_repo, _number, _issue, _policy, *, pr=None):
                return identity(), {}

        class FailingRuntime:
            verifier = FakeVerifier()

            @staticmethod
            def target(_repo, _number, _issue, *, pr=None):
                return identity(), {}

            @staticmethod
            def collect(_repo, _number, _issue):
                raise controller.Blocked("evidence collector unavailable")

        api = FakeApi()
        api.request = lambda path, **_kwargs: pr() if path.endswith("/pulls/22") else FakeApi.request(
            api, path, **_kwargs
        )
        result = controller.evaluate_one(
            api=api, runtime=FailingRuntime(), policy=POLICY, operator_policy=OPERATOR_POLICY,
            repository=REPOSITORY, pull_number=22, app_id=7001,
            workflow_sha="b" * 40, run_id="100", run_attempt=1,
            details_url="https://example.test/run/100",
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(api.last_conclusion, "failure")
        self.assertIn("Correct the reported cause", result["resumption_condition"])

    def test_workflow_has_no_candidate_trigger_or_candidate_checkout(self):
        workflow = (ROOT / ".github/workflows/approval-authority.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("schedule:", workflow)
        self.assertNotIn("\n  pull_request:", workflow)
        self.assertIn("refs/heads/main", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertNotIn("trusted/solverskills", workflow)
        self.assertNotIn("ref: ${{ github.event.pull_request.head.sha }}", workflow)
        self.assertIn("secrets.APP_PRIVATE_KEY", workflow)
        self.assertIn("steps.activation.outputs.active == 'true'", workflow)
        self.assertIn("repositories: solverskills", workflow)
        self.assertIn("permission-checks: write", workflow)
        self.assertIn("persist-credentials: false", workflow)
        update_job = workflow.split("  authorize-controller-update:", 1)[1]
        self.assertIn("APP_INSTALLATION_TOKEN: ${{ steps.update-app-token.outputs.token }}", update_job)
        self.assertIn("GITHUB_SHA: ${{ github.sha }}", update_job)
        self.assertIn("secrets.APP_PRIVATE_KEY", update_job)
        self.assertIn("name: approval-authority", update_job)
        self.assertNotIn("GITHUB_TOKEN:", update_job)
        self.assertNotIn("\n      checks: write\n", update_job)
        self.assertNotIn("trusted/solverskills", update_job)
        self.assertLess(
            update_job.index("python src/controller.py --update-preflight"),
            update_job.index("id: update-app-token"),
        )
        self.assertEqual(update_job.count("CONTROLLER_UPDATES_ENABLED: ${{ vars.CONTROLLER_UPDATES_ENABLED }}"), 2)


class ControllerUpdateAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeAdminApi()
        self.operator_policy_raw = (ROOT / "policy/session-review-policy.json").read_bytes()
        self.operator_policy = json.loads(self.operator_policy_raw.decode("utf-8"))
        self.snapshot = controller.controller_update_snapshot(
            self.api,
            repository=controller.UPDATE_REPOSITORY,
            pull_number=7,
            expected_base_sha=BASE,
        )

    def add_review(self, **overrides):
        report = {
            "schema_version": 1,
            "identity": self.snapshot,
            "assurance": controller.UPDATE_ASSURANCE,
            "acknowledgement": controller.UPDATE_ACKNOWLEDGEMENT,
            "implementation_context": "https://example.test/controller-change",
            "audit_context": "https://example.test/separate-update-review",
            "separate_context_attested": True,
            "conclusion": "approved",
            "findings": [],
        }
        report.update(overrides.pop("report", {}))
        comment = {
            "id": 501,
            "body": controller.UPDATE_REVIEW_PREFIX + json.dumps(report, sort_keys=True),
            "created_at": "2026-12-14T12:00:00Z",
            "updated_at": "2026-12-14T12:00:00Z",
            "user": {"id": 255721831, "login": "crgasparoto-br", "type": "User"},
        }
        comment.update(overrides)
        self.api.comments = [comment]
        return comment

    def authorize(self, api=None, **overrides):
        options = {
            "api": api or self.api,
            "policy": POLICY,
            "pull_number": 7,
            "expected_base_sha": BASE,
            "operator_policy_raw": self.operator_policy_raw,
            "workflow_sha": "b" * 40,
            "run_id": "200",
            "run_attempt": 1,
            "app_id": TEST_APP_ID,
            "actor_id": "255721831",
            "event_name": "workflow_dispatch",
            "ref": "refs/heads/main",
            "explicitly_authorized": "true",
            "details_url": "https://example.test/actions/runs/200",
        }
        options.update(overrides)
        return controller.authorize_controller_update(**options)

    def test_exact_diff_review_and_explicit_dispatch_authorize_admin_check(self):
        self.add_review()
        result = self.authorize()
        self.assertEqual(result["state"], "authorized")
        self.assertEqual(result["head_sha"], HEAD)
        self.assertEqual(self.api.last_conclusion, "success")
        self.assertEqual(self.api.post_count, 1)

    def test_missing_edited_or_wrong_identity_review_fails_check(self):
        cases = [
            {"comments": []},
            {"comment_overrides": {"updated_at": "2026-12-14T12:01:00Z"}},
            {"report": {"identity": {**self.snapshot, "head_sha": "9" * 40}}},
            {"report": {"separate_context_attested": False}},
            {"report": {"audit_context": "https://example.test/controller-change"}},
        ]
        for case in cases:
            with self.subTest(case=case):
                api = FakeAdminApi()
                snapshot = controller.controller_update_snapshot(
                    api,
                    repository=controller.UPDATE_REPOSITORY,
                    pull_number=7,
                    expected_base_sha=BASE,
                )
                self.snapshot = snapshot
                if case.get("comments") is not None:
                    api.comments = case["comments"]
                else:
                    self.add_review(**case.get("comment_overrides", {}), report=case.get("report", {}))
                    api.comments = self.api.comments
                result = self.authorize(api=api)
                self.assertEqual(result["state"], "blocked")
                self.assertEqual(api.last_conclusion, "failure")

    def test_operator_or_explicit_administrative_action_is_required(self):
        self.add_review()
        with self.assertRaises(controller.Blocked):
            self.authorize(actor_id="42")
        self.assertEqual(self.api.post_count, 0)
        with self.assertRaises(controller.Blocked):
            self.authorize(explicitly_authorized="false")
        self.assertEqual(self.api.post_count, 0)

    def test_review_watermark_prevents_fallback_and_concurrent_diff_change_blocks(self):
        self.add_review()
        self.api.checks.append({
            "id": 800,
            "name": controller.UPDATE_CHECK_NAME,
            "app": {"id": TEST_APP_ID},
            "head_sha": HEAD,
            "external_id": "c" * 64,
            "status": "completed",
            "conclusion": "failure",
            "output": {"text": '{"minimum_comment_id": 510, "review_comment_id": 510}'},
        })
        result = self.authorize()
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(self.api.last_conclusion, "failure")

        race_api = FakeAdminApi()
        race_snapshot = controller.controller_update_snapshot(
            race_api,
            repository=controller.UPDATE_REPOSITORY,
            pull_number=7,
            expected_base_sha=BASE,
        )
        self.snapshot = race_snapshot
        self.add_review()
        race_api.comments = self.api.comments
        race_api.mutate_on_final_pr_read = True
        result = self.authorize(api=race_api)
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(race_api.last_conclusion, "failure")


class IndependentCollectorTests(unittest.TestCase):
    def test_collection_accepts_different_product_bases_without_validator_equality(self):
        class FakePinnedVerifier:
            trusted_paths = {
                ".github/workflows/session-review.yml",
                "scripts/session_review.py",
                "scripts/verify_session_review.py",
            }

            def __init__(self, base_sha, product_policy_raw, validator_version):
                self.base_sha = base_sha
                self.product_policy_raw = product_policy_raw
                self.validator_version = validator_version
                self.requested_content = []
                self.prepare_called = False
                self.origin = {
                    "run_id": "12",
                    "verifier_job_id": "13",
                    "artifact_id": "14",
                    "artifact_digest": "b" * 64,
                }
                self.github_facts = SimpleNamespace(
                    session_evidence_check=lambda _base, _mode: "evidence-check",
                    technical_web_root=lambda: "https://github.com",
                    bind_technical_artifact=lambda _identity, _check, _api: (None, self.origin),
                )
                self.issue = {"number": 23, "title": "Issue", "body": "Requirement"}
                self.pr = {
                    "number": 22,
                    "state": "open",
                    "draft": False,
                    "changed_files": 1,
                    "base": {
                        "ref": "main",
                        "sha": base_sha,
                        "repo": {"full_name": REPOSITORY},
                    },
                    "head": {
                        "sha": HEAD,
                        "repo": {"full_name": REPOSITORY},
                    },
                    "merge_commit_sha": PREVIEW,
                }

            def api(self, path):
                if path.endswith("/pulls/22"):
                    return self.pr
                if path.endswith(f"/commits/{HEAD}/check-runs?per_page=100"):
                    return {"check_runs": [{
                        "id": 11,
                        "name": "evidence-check",
                        "head_sha": HEAD,
                        "details_url": (
                            f"https://github.com/{REPOSITORY}/actions/runs/12/job/13"
                        ),
                    }]}
                raise AssertionError(f"unexpected API call: {path}")

            def content(self, _repo, path, sha):
                self.requested_content.append(path)
                if path in self.trusted_paths:
                    return self.validator_version, "blob"
                if path != SessionModule.POLICY_PATH or sha != self.base_sha:
                    raise AssertionError("unexpected product policy read")
                return self.product_policy_raw, "policy-blob"

            def target(self, _repo, _number, _issue, policy_raw, *, pr=None):
                target_pr = pr or self.pr
                return (
                    identity(
                        base_sha=target_pr["base"]["sha"],
                        policy_sha256=controller.sha256(policy_raw),
                    ),
                    self.issue,
                )

            @staticmethod
            def pages(_repo, endpoint):
                if endpoint == "pulls/22/files":
                    return [{"filename": "src/validator.py", "status": "modified"}]
                raise AssertionError(f"unexpected page request: {endpoint}")

            @staticmethod
            def freeze_files(*_args):
                return {"head/src/validator.py": "candidate data"}, {"src/validator.py": "diff"}

            @staticmethod
            def trusted_audit_transport(_identity):
                return {"mode": "native-github-audit", "contract_sha256": "a" * 64}

            def certified_evidence(self, identity_value, _checks, _directory, _transport):
                return ({
                    "artifact_digest": "b" * 64,
                    "artifact_id": "14",
                    "audit_transport": "native-github-audit",
                    "native_contract_sha256": "a" * 64,
                    "technical_check_ids": [11],
                    "technical_evidence_origin": self.origin,
                    "merge_preview_reconciliation": {
                        "certified_sha": identity_value["merge_preview_sha"],
                    },
                }, {"positive-control"})

            @staticmethod
            def requirements(_repo, _issue):
                return [{"candidate_key": "REQ-1"}]

            @staticmethod
            def reconcile_target(packet, observed):
                if packet["identity"] != observed:
                    raise ValueError("identity changed")
                return None

            def prepare(self, *_args, **_kwargs):
                self.prepare_called = True
                raise AssertionError("prepare() enforces product-validator equality")

            @staticmethod
            def require(condition, reason):
                if not condition:
                    raise ValueError(reason)

        class SessionModule:
            POLICY_PATH = ".github/session-review-policy.json"
            ASSURANCE = "operator-attested-session-review"

        packets = []
        for base_sha, policy_raw, validator_version in (
            ("8" * 40, b'{"revision":"base-a"}', b"validator-a"),
            ("9" * 40, b'{"revision":"base-b"}', b"validator-b"),
        ):
            pinned = FakePinnedVerifier(base_sha, policy_raw, validator_version)
            runtime = controller.TrustedRuntime.__new__(controller.TrustedRuntime)
            runtime.verifier = pinned
            runtime.session = SessionModule()
            packet = runtime.collect(REPOSITORY, 22, 23)
            packets.append(packet)
            self.assertFalse(pinned.prepare_called)
            self.assertEqual(
                pinned.requested_content,
                [SessionModule.POLICY_PATH, SessionModule.POLICY_PATH],
            )
            self.assertNotIn(".github/workflows/session-review.yml", pinned.requested_content)
            self.assertNotIn("scripts/verify_session_review.py", pinned.requested_content)
            audit_module = SimpleNamespace(
                required_checks_green=lambda *_args, **_kwargs: None,
                trusted_workflow_check=lambda *_args, **_kwargs: True,
            )
            with patch.dict("sys.modules", {"verify_independent_pr_audit": audit_module}):
                runtime.recheck_inputs(packet)

        self.assertNotEqual(
            packets[0]["identity"]["base_sha"],
            packets[1]["identity"]["base_sha"],
        )
        self.assertNotEqual(
            packets[0]["identity"]["policy_sha256"],
            packets[1]["identity"]["policy_sha256"],
        )
        self.assertEqual(
            packets[0]["identity"]["head_sha"],
            packets[1]["identity"]["head_sha"],
        )


if __name__ == "__main__":
    unittest.main()
