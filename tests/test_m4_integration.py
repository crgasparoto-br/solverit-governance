import copy
import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from src.controller import Blocked, CHECK_NAME
from src.m4_integration import (
    REPO, TECHNICAL, execute_candidate, load_integration, reconcile_sent, rule_digest,
)
from src.m3_review import PREFIX, collect_input, operator_policy, prepare_provenance, verify_live
from src.m4_backend import CapacityBlocked, load_backend, open_candidate_service
from src.m4_capacity import PRODUCT_RECOVERY, LEDGER_RECOVERY
from src.m4_record import event, record_current
from src.m4_reconcile import reconcile_current
from src.m4_runtime import dispatch
import test_m4_reconcile as fixtures


class IntegrationApi:
    """External REST fixture; no merge or check is sent to GitHub."""

    def __init__(self, api, identity):
        self.api = api
        self.identity = identity
        self.prefix = "/repos/" + REPO
        self.app_id, self.actor_id = 7001, 7002
        self.repo_id = 7003
        self.required = {**TECHNICAL, CHECK_NAME: self.app_id}
        self.checks = [
            {"id": i + 1, "name": name, "app": {"id": app},
             "head_sha": identity["head_sha"], "status": "completed", "conclusion": "success"}
            for i, (name, app) in enumerate(TECHNICAL.items())
        ]
        self.merge_sends = 0
        self.check_writes = 0
        self.merge_mode = "success"
        self.after_success_check = None
        self.on_merge_send = None
        self.merged = False
        self.merge_sha = "9" * 40
        self.merge_message = None
        common = {"source": REPO, "source_type": "Repository", "target": "branch",
                  "enforcement": "active",
                  "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}}
        self.substantive = {**copy.deepcopy(common), "id": 80, "bypass_actors": [],
                            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"},
                                      {"type": "pull_request", "parameters": {"allowed_merge_methods": ["merge"]}},
                                      {"type": "required_status_checks", "parameters": {
                                          "strict_required_status_checks_policy": True,
                                          "do_not_enforce_on_create": False,
                                          "required_status_checks": [
                                              {"context": name, "integration_id": app}
                                              for name, app in self.required.items()]}}]}
        self.exclusive = {**copy.deepcopy(common), "id": 81, "bypass_actors": [
            {"actor_id": self.app_id, "actor_type": "Integration", "bypass_mode": "pull_request"}],
                          "rules": [{"type": "update"}]}

    def policy(self):
        return {**load_integration(), "enabled": True, "product_repository_id": self.repo_id,
                "approval_app_id": self.app_id, "executor_actor_id": self.actor_id,
                "substantive_ruleset_id": 80, "exclusive_ruleset_id": 81,
                "substantive_ruleset_sha256": rule_digest(self.substantive),
                "exclusive_ruleset_sha256": rule_digest(self.exclusive)}

    def request(self, path, *, method="GET", data=None):
        if path == self.prefix:
            return {**self.api.request(path), "id": self.repo_id, "full_name": REPO,
                    "allow_auto_merge": False, "allow_merge_commit": True}
        if path == f"{self.prefix}/rulesets/80":
            return copy.deepcopy(self.substantive)
        if path == f"{self.prefix}/rulesets/81":
            return copy.deepcopy(self.exclusive)
        if path == f"{self.prefix}/git/ref/heads/main":
            return {"ref": "refs/heads/main", "object": {"sha": self.identity["base_sha"]}}
        if path == f"{self.prefix}/pulls/22" and method == "GET":
            result = {**self.api.request(path), "mergeable": True}
            if self.merged:
                result.update(state="closed", merged=True, merged_by={"id": self.actor_id},
                              merge_commit_sha=self.merge_sha)
            return result
        if path == f"{self.prefix}/git/commits/{self.merge_sha}" and self.merged:
            tree = "8" * 40 if self.merge_mode == "wrong_tree" else self.identity["tree_sha"]
            return {"sha": self.merge_sha, "parents": [{"sha": self.identity["base_sha"]},
                                                        {"sha": self.identity["head_sha"]}],
                    "tree": {"sha": tree}, "message": self.merge_message}
        if path == f"{self.prefix}/check-runs" and method == "POST":
            self.check_writes += 1
            row = {**data, "id": 99, "app": {"id": self.app_id}, "conclusion": None}
            self.checks.append(row)
            return copy.deepcopy(row)
        if path == f"{self.prefix}/check-runs/99":
            row = next(row for row in self.checks if row["id"] == 99)
            if method == "PATCH":
                self.check_writes += 1
                row.update(copy.deepcopy(data))
                if row.get("conclusion") == "success" and self.after_success_check:
                    self.after_success_check()
            return copy.deepcopy(row)
        if path == f"{self.prefix}/pulls/22/merge" and method == "PUT":
            self.merge_sends += 1
            if self.on_merge_send:
                self.on_merge_send()
            assert data["sha"] == self.identity["head_sha"] and data["merge_method"] == "merge"
            self.merge_message = data["commit_message"]
            if self.merge_mode == "unknown_no_effect":
                raise OSError("transport outcome unknown")
            self.merged = True
            if self.merge_mode == "lost_ack":
                raise OSError("transport outcome unknown")
            return {"merged": True, "sha": self.merge_sha}
        if method != "GET" or data is not None:
            raise AssertionError("unexpected external write")
        return self.api.request(path)

    def pages(self, path, *, field=None):
        if path == f"{self.prefix}/rules/branches/main":
            return [{**copy.deepcopy(rule), "ruleset_id": row["id"],
                     "ruleset_source": row["source"], "ruleset_source_type": row["source_type"]}
                    for row in (self.substantive, self.exclusive) for rule in row["rules"]]
        if path.startswith(f"{self.prefix}/commits/") and "/check-runs?" in path:
            return copy.deepcopy(self.checks)
        return self.api.pages(path, field=field)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        base = fixtures.M4ReconciliationTests("test_current_decision_is_revalidated_without_writing_a_new_one")
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.base = base
        self.ledger = base.ledger
        self.fixture = base.fixture
        self.api = IntegrationApi(self.fixture.api, self.fixture.identity)
        self.policy = self.api.policy()

    def execute(self):
        f = self.fixture
        return execute_candidate(self.api, self.api, self.api, self.api, self.ledger,
                                 self.policy, f.context, 40, f.raw, 50)

    def state(self):
        return self.ledger.read()[1][22]

    def test_real_m2_m3_ledger_and_check_path_consumes_exactly_once(self):
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED")
        self.assertEqual(self.api.merge_sends, 1)
        self.assertEqual(self.state()["status"], "consumed")
        self.assertEqual(self.state()["integration"]["state"], "merge_confirmed")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.api.merge_sends, 1)

    def test_lost_merge_ack_only_reconciles_exact_material(self):
        self.api.merge_mode = "lost_ack"
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED")
        self.assertEqual(self.api.merge_sends, 1)

    def test_unknown_merge_never_retries_even_in_new_invocation(self):
        self.api.merge_mode = "unknown_no_effect"
        self.assertEqual(self.execute()["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(self.state()["integration"]["state"], "sending")
        self.assertEqual(reconcile_sent(self.api, self.ledger, 22)["state"], "MERGE_OUTCOME_UNKNOWN")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            self.execute()
        self.assertEqual(self.api.merge_sends, 1)

    def test_wrong_result_tree_keeps_reservation_unresolved(self):
        self.api.merge_mode = "wrong_tree"
        self.assertEqual(self.execute()["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(self.state()["integration"]["state"], "sending")

    def test_lost_reservation_ack_never_sends_check_or_merge(self):
        self.base.git.uncertain = True
        with self.assertRaisesRegex(Blocked, "reservation write outcome uncertain"):
            self.execute()
        self.assertEqual(self.api.merge_sends, 0)
        self.assertEqual(self.api.check_writes, 0)
        self.assertEqual(self.state()["integration"]["state"], "reserved")

    def test_review_deleted_after_check_success_blocks_send(self):
        self.api.after_success_check = lambda: self.fixture.api.comments.clear()
        self.assertEqual(self.execute()["state"], "BLOCKED_BEFORE_SEND")
        self.assertEqual(self.api.merge_sends, 0)
        self.assertEqual(self.state()["integration"]["state"], "aborted_before_send")
        self.assertEqual(self.api.checks[-1]["conclusion"], "failure")

    def test_ruleset_without_bypass_readback_is_not_empty_bypass(self):
        self.api.substantive.pop("bypass_actors")
        with self.assertRaisesRegex(ValueError, "incomplete ruleset"):
            self.execute()
        self.assertEqual(self.api.check_writes, 0)
        self.assertEqual(self.api.merge_sends, 0)

    def test_old_green_check_alone_cannot_resurrect_revoked_review(self):
        self.api.checks.append({"id": 55, "name": CHECK_NAME, "app": {"id": self.api.app_id},
                                "head_sha": self.fixture.identity["head_sha"],
                                "status": "completed", "conclusion": "success"})
        self.ledger.append(event("revoke", 22, 50))
        with self.assertRaisesRegex(ValueError, "no current"):
            self.execute()
        self.assertEqual(self.api.merge_sends, 0)

    def test_two_executors_cannot_both_reserve_the_same_decision(self):
        head, states, _ = self.ledger.read()
        decision = states[22]["decision"]
        identity = self.fixture.identity
        self.base.git.barrier = threading.Barrier(2)

        def try_reserve(nonce):
            reservation = event("reserve", 22, 50,
                                decision_operation=decision["operation"],
                                attempt_nonce=nonce, identity_sha256=decision["identity_sha256"],
                                base_sha=identity["base_sha"], head_sha=identity["head_sha"],
                                tree_sha=identity["tree_sha"],
                                merge_preview_sha=identity["merge_preview_sha"],
                                executor_actor_id=self.api.actor_id)
            try:
                self.ledger.append(reservation, require_new=True, expected_head=head)
                return "reserved"
            except Blocked:
                return "blocked"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(try_reserve, ["1" * 32, "2" * 32]))
        self.assertCountEqual(outcomes, ["reserved", "blocked"])
        self.assertEqual(self.state()["integration"]["state"], "reserved")
        self.assertEqual(self.api.merge_sends, 0)

    def test_protection_change_after_successful_check_blocks_send(self):
        self.api.after_success_check = lambda: self.api.exclusive.update(enforcement="disabled")
        self.assertEqual(self.execute()["state"], "BLOCKED_BEFORE_SEND")
        self.assertEqual(self.api.merge_sends, 0)
        self.assertEqual(self.state()["integration"]["state"], "aborted_before_send")
        self.assertEqual(self.api.checks[-1]["conclusion"], "failure")

    def test_revocation_or_supersession_wins_before_send_fence(self):
        for kind in ("revoke", "observe"):
            with self.subTest(kind=kind):
                # Each scenario uses an independent signed ledger/REST fixture.
                base = fixtures.M4ReconciliationTests(
                    "test_current_decision_is_revalidated_without_writing_a_new_one")
                base.setUp()
                self.addCleanup(base.doCleanups)
                f = base.fixture
                api = IntegrationApi(f.api, f.identity)
                ledger = base.ledger
                append = ledger.append

                def interleave(row, **kwargs):
                    if row["kind"] == "send_started":
                        if kind == "revoke":
                            append(event("revoke", 22, 50))
                        else:
                            append(event("observe", 22, 51, review_sha256="7" * 64))
                    return append(row, **kwargs)

                with patch.object(ledger, "append", side_effect=interleave):
                    result = execute_candidate(api, api, api, api, ledger, api.policy(),
                                               f.context, 40, f.raw, 50)
                self.assertEqual(result["state"], "BLOCKED_BEFORE_SEND")
                self.assertEqual(api.merge_sends, 0)
                self.assertEqual(api.checks[-1]["conclusion"], "failure")
                state = ledger.read()[1][22]
                self.assertEqual(state["status"], "revoked" if kind == "revoke" else "observed")

    def test_late_revocation_is_durable_and_reported_not_hidden_as_success(self):
        def invalidate():
            self.ledger.append(event("revoke", 22, 50))
            self.assertEqual(self.state()["status"], "invalidation_pending")
        self.api.on_merge_send = invalidate
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.api.merge_sends, 1)
        self.assertEqual(self.state()["status"], "revoked")
        self.assertEqual(self.state()["integration"]["invalidation"]["kind"], "revoke")

    def scan(self):
        f = self.fixture
        return dispatch(self.api, self.api, None, None, self.ledger, self.policy,
                        f.context.admin_sha, "scan", 0, 0, 0, 0, 0, lambda _: f.raw)

    def test_deleted_review_during_successful_send_is_observed_from_rest(self):
        self.api.on_merge_send = lambda: self.fixture.api.comments.clear()
        result = self.execute()
        self.assertEqual(result["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(result["review_state"], "INVALIDATED")
        self.assertEqual(self.state()["status"], "revoked")
        invalidation = self.state()["integration"]["invalidation"]
        self.assertEqual(invalidation["kind"], "review_invalidated")
        self.assertEqual(invalidation["reason"], "review_missing")
        self.assertEqual(invalidation["observed_comment_id"], 0)
        self.assertEqual(self.scan()["results"], [])
        self.assertEqual(self.api.merge_sends, 1)

    def test_deleted_review_during_uncertain_send_is_preserved_without_retry(self):
        self.api.merge_mode = "unknown_no_effect"
        self.api.on_merge_send = lambda: self.fixture.api.comments.clear()
        result = self.execute()
        self.assertEqual(result["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(result["review_state"], "INVALIDATED")
        self.assertEqual(self.state()["status"], "invalidation_pending")
        self.assertEqual(self.state()["integration"]["invalidation"]["reason"], "review_missing")
        before = self.base.git.writes
        later = self.scan()["results"][0]
        self.assertEqual(later["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(later["review_state"], "INVALIDATED")
        self.assertEqual(self.base.git.writes, before)
        self.assertEqual(self.api.merge_sends, 1)

    def test_edited_review_during_send_is_observed_from_rest(self):
        def edit():
            row = self.fixture.api.comments[0]
            row["body"] += " edited"
            row["updated_at"] = "2026-12-14T12:08:00Z"
        self.api.on_merge_send = edit
        result = self.execute()
        self.assertEqual(result["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        invalidation = self.state()["integration"]["invalidation"]
        self.assertEqual(invalidation["reason"], "review_modified")
        self.assertEqual(invalidation["observed_comment_id"], 50)
        self.assertNotEqual(invalidation["observed_review_sha256"],
                            self.state()["integration"]["decision"]["review_sha256"])

    def test_newer_review_during_send_preserves_watermark_after_deletion(self):
        def supersede():
            row = self.fixture.api.comments[0]
            self.fixture.api.comments.append({**row, "id": 51,
                "url": row["url"].replace("/50", "/51")})
        self.api.on_merge_send = supersede
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.fixture.api.comments.pop()
        self.assertEqual(reconcile_sent(self.api, self.ledger, 22)["review_state"], "INVALIDATED")
        self.assertEqual(self.state()["watermark"], 51)
        self.assertEqual(self.state()["integration"]["invalidation"]["reason"], "review_superseded")
        self.assertEqual(self.api.merge_sends, 1)

    def test_scan_detects_review_deleted_after_confirmed_merge(self):
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED")
        self.fixture.api.comments.clear()
        result = self.scan()["results"][0]
        self.assertEqual(result["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.state()["integration"]["invalidation"]["reason"], "review_missing")
        self.assertEqual(self.state()["status"], "revoked")
        self.assertEqual(self.scan()["results"], [])
        self.assertEqual(self.api.merge_sends, 1)

    def test_unchanged_review_followup_is_bounded_and_explicit_recovery_still_inspects(self):
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED")
        first = self.scan()["results"][0]
        self.assertEqual(first["review_state"], "UNCHANGED_OBSERVED")
        self.assertEqual(self.state()["integration"]["review_followup"]["kind"], "review_followup")
        self.assertEqual(self.scan()["results"], [])
        self.fixture.api.comments.clear()
        later = reconcile_sent(self.api, self.ledger, 22)
        self.assertEqual(later["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.api.merge_sends, 1)

    def test_review_api_failure_during_send_is_unknown_not_clean_or_revoked(self):
        pages = self.api.pages

        def unavailable(path, *, field=None):
            if path.endswith("/issues/22/comments"):
                raise OSError("review inventory unavailable")
            return pages(path, field=field)

        self.api.on_merge_send = lambda: setattr(self.api, "pages", unavailable)
        result = self.execute()
        self.assertEqual(result["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(result["review_state"], "UNKNOWN")
        self.assertEqual(self.state()["integration"]["state"], "sending")
        self.assertNotIn("invalidation", self.state()["integration"])
        self.api.pages = pages
        self.fixture.api.comments.clear()
        later = self.scan()["results"][0]
        self.assertEqual(later["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.api.merge_sends, 1)

    def test_uncertain_invalidation_write_never_becomes_clean_success(self):
        self.api.on_merge_send = lambda: self.fixture.api.comments.clear()
        append = self.ledger.append

        def fail_invalidation(row, **kwargs):
            if row["kind"] == "review_invalidated":
                self.base.git.fail_before_write = True
            return append(row, **kwargs)

        with patch.object(self.ledger, "append", side_effect=fail_invalidation):
            result = self.execute()
        self.assertEqual(result["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(result["review_state"], "UNKNOWN")
        self.assertEqual(self.state()["integration"]["state"], "sending")
        self.assertNotIn("invalidation", self.state()["integration"])
        self.assertIn("review_observation", self.state()["integration"])
        self.base.git.fail_before_write = False
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.api.merge_sends, 1)

    def restart_ledger(self):
        self.ledger = type(self.ledger)(self.base.git, genesis=self.ledger.genesis,
                                       keys=self.base.keys)

    def test_observed_supersession_with_failed_persistence_cannot_recover_as_clean_success(self):
        def supersede():
            row = self.fixture.api.comments[0]
            self.fixture.api.comments.append({**row, "id": 51,
                "url": row["url"].replace("/50", "/51")})
        self.api.on_merge_send = supersede
        append = self.ledger.append
        observed = []

        def fail_after_observation(row, **kwargs):
            if row["kind"] == "review_invalidated":
                marker = self.state()["integration"]["review_observation"]
                self.assertEqual(marker["kind"], "review_observation_started")
                self.assertEqual(marker["reservation_operation"], row["reservation_operation"])
                observed.append(row["observed_comment_id"])
                self.base.git.fail_before_write = True
            return append(row, **kwargs)

        with patch.object(self.ledger, "append", side_effect=fail_after_observation):
            first = self.execute()
        self.assertEqual(observed, [51])
        self.assertEqual(first["state"], "MERGE_OUTCOME_UNKNOWN")
        pending = self.state()["integration"]["review_observation"]
        self.assertNotIn("invalidation", self.state()["integration"])

        # The evidence is gone before a different runner reads the ledger.
        self.fixture.api.comments.pop()
        self.base.git.fail_before_write = False
        self.restart_ledger()
        recovered = self.scan()["results"][0]
        self.assertEqual(recovered["state"], "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        self.assertEqual(recovered["review_state"], "UNKNOWN")
        self.assertEqual(self.state()["integration"]["review_observation"], pending)
        self.assertNotIn("review_followup", self.state()["integration"])
        self.assertNotIn("invalidation", self.state()["integration"])
        # No knowledge of comment 51 is fabricated from the remaining API.
        self.assertEqual(self.state()["watermark"], 50)
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            self.execute()
        self.assertEqual(self.api.merge_sends, 1)

    def test_lost_merge_ack_with_actual_invalidation_is_not_clean_success(self):
        self.api.merge_mode = "lost_ack"
        self.api.on_merge_send = lambda: self.fixture.api.comments.clear()
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED_WITH_PENDING_INVALIDATION")
        self.assertEqual(self.state()["integration"]["invalidation"]["reason"], "review_missing")
        self.assertEqual(self.api.merge_sends, 1)

    def test_observation_start_failure_prevents_external_review_read(self):
        pages = self.api.pages
        reads = []

        def after_send():
            self.base.git.fail_before_write = True
            def track(path, *, field=None):
                if path.endswith("/issues/22/comments"):
                    reads.append(path)
                return pages(path, field=field)
            self.api.pages = track

        self.api.on_merge_send = after_send
        self.assertEqual(self.execute()["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(reads, [])
        self.assertNotIn("review_observation", self.state()["integration"])
        self.base.git.fail_before_write = False
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED")
        self.assertEqual(self.api.merge_sends, 1)

    def test_lost_observation_start_ack_does_not_permit_inspection_or_clean_recovery(self):
        append = self.ledger.append
        pages = self.api.pages
        reads = []

        def track_after_send():
            def track(path, *, field=None):
                if path.endswith("/issues/22/comments"):
                    reads.append(path)
                return pages(path, field=field)
            self.api.pages = track

        def lose_start(row, **kwargs):
            if row["kind"] == "review_observation_started":
                self.base.git.uncertain = True
            return append(row, **kwargs)

        self.api.on_merge_send = track_after_send
        with patch.object(self.ledger, "append", side_effect=lose_start):
            self.assertEqual(self.execute()["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(reads, [])
        pending = self.state()["integration"]["review_observation"]
        self.base.git.uncertain = False
        self.restart_ledger()
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        self.assertEqual(self.state()["integration"]["review_observation"], pending)
        self.assertEqual(self.api.merge_sends, 1)

    def test_failed_followup_after_prior_clean_observation_retains_uncertainty(self):
        self.assertEqual(self.execute()["state"], "MERGE_CONFIRMED")
        # Complete the finite follow-up first. A later explicit recovery must
        # not disappear from scan if its new observation fails to persist.
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED")
        row = self.fixture.api.comments[0]
        self.fixture.api.comments.append({**row, "id": 51,
            "url": row["url"].replace("/50", "/51")})
        append = self.ledger.append
        observed = []

        def fail_invalidation(value, **kwargs):
            if value["kind"] == "review_invalidated":
                observed.append(value["observed_comment_id"])
                self.base.git.fail_before_write = True
            return append(value, **kwargs)

        with patch.object(self.ledger, "append", side_effect=fail_invalidation):
            self.assertEqual(reconcile_sent(self.api, self.ledger, 22)["state"],
                             "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        self.assertEqual(observed, [51])
        pending = self.state()["integration"]["review_observation"]
        self.fixture.api.comments.pop()
        self.base.git.fail_before_write = False
        self.restart_ledger()
        self.assertEqual(self.scan()["results"][0]["state"], "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        self.assertEqual(self.state()["integration"]["review_observation"], pending)
        self.assertEqual(self.api.merge_sends, 1)

    def test_uncertain_send_fence_never_sends_and_remains_unresolved(self):
        append = self.ledger.append

        def lose_fence(row, **kwargs):
            if row["kind"] == "send_started":
                self.base.git.uncertain = True
            return append(row, **kwargs)

        with patch.object(self.ledger, "append", side_effect=lose_fence):
            self.assertEqual(self.execute()["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(self.api.merge_sends, 0)
        self.assertEqual(self.state()["integration"]["state"], "sending")

    def test_inactive_default_never_calls_external_api(self):
        self.policy = load_integration()
        with self.assertRaisesRegex(ValueError, "inactive"):
            self.execute()
        self.assertEqual(self.api.check_writes, 0)
        self.assertEqual(self.api.merge_sends, 0)



class RecoveredIntegrationTests(unittest.TestCase):
    """Real M2 ZIP, M3, bounded REST reader/writer, signed M4 and effect simulation."""

    def delivery(self, commits=1, changed_files=4):
        base = fixtures.M4ReconciliationTests("test_current_decision_is_revalidated_without_writing_a_new_one")
        base.setup_ledger()
        self.addCleanup(base.doCleanups)
        f = fixtures.transport_fixture.M3IntegratedTransportTests("test_completed_m2_zip_to_substantive_current_review")
        f.build_transport((commits, changed_files))
        api = IntegrationApi(f.api, f.identity)
        config = load_backend()
        config.update(enabled=True, genesis=fixtures.git_fixture.GENESIS,
                      minimum_head=fixtures.git_fixture.GENESIS,
                      public_key_der_hex=base.der.hex(), public_key_sha256=base.pin,
                      writer_app_id=111, writer_installation_id=222, writer_ruleset_id=333)

        def service(product_limit=None, ledger_limit=None):
            candidate = copy.deepcopy(config)
            if product_limit is not None:
                candidate["limits"]["product_requests"] = product_limit
            if ledger_limit is not None:
                candidate["limits"]["ledger_requests"] = ledger_limit
            return open_candidate_service(fixtures.PagedProduct(api), base.git,
                                          candidate, private_key=base.private)

        reader, _ = service()
        operator, _ = operator_policy()
        review_input = collect_input(reader, f.context, 40, f.raw)
        prepared = prepare_provenance(reader, review_input, operator)
        proof = prepared["packet"]["implementation_provenance"]
        self.assertEqual(len(proof["commits"]), commits)
        self.assertEqual(len(prepared["packet"]["diffs"]), changed_files)
        comment = f.make_review(prepared)
        envelope = json.loads(comment["body"][len(PREFIX):])
        envelope["report"]["sessions"].update(
            implementation={"type": "github-implementation-provenance",
                            "original_session_unavailable": True, "github": proof},
            audit="https://chatgpt.com/c/fixture-independent-review")
        comment["body"] = PREFIX + json.dumps(envelope)
        f.api.comments = [comment]
        self.assertEqual(verify_live(reader, review_input, operator, 50)["kind"],
                         "REVIEW_VALIDATED_NOT_AUTHORIZATION")
        return base, f, api, service, config

    def record(self, f, service):
        reader, writer = service()
        result = record_current(reader, writer, f.context, 40, f.raw, 50)
        self.assertEqual(result["kind"], "M4_LEDGER_RECORD_NOT_AUTHORIZATION")
        return reader, writer

    def test_recovered_material_shape_boundaries_fit_real_m4_budgets(self):
        # Both maximal shapes of the recovered route: the product PR's four
        # changed files / one commit, and four commits / three changed files.
        for commits, changed in ((1, 4), (4, 3)):
            with self.subTest(commits=commits, changed_files=changed):
                base, f, api, service, config = self.delivery(commits, changed)
                reader, writer = self.record(f, service)
                usage = {"record": config["limits"]["product_requests"] - reader.budget.remaining}
                self.assertGreater(reader.budget.remaining, 0)
                self.assertGreater(writer.api.budget.remaining, 0)
                reader, writer = service()
                before = base.git.writes
                outcome = reconcile_current(reader, writer, f.context, 40, f.raw)
                self.assertEqual(outcome["state"], "CURRENT_OBSERVED")
                self.assertEqual(base.git.writes, before)
                usage["reconcile"] = config["limits"]["product_requests"] - reader.budget.remaining
                self.assertGreater(reader.budget.remaining, 0)
                self.assertGreater(writer.api.budget.remaining, 0)
                reader, writer = service()
                outcome = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                            f.context, 40, f.raw, 50)
                self.assertEqual(outcome["state"], "MERGE_CONFIRMED")
                self.assertEqual(api.merge_sends, 1)
                self.assertEqual(base.ledger.read()[1][22]["status"], "consumed")
                usage["integrate"] = config["limits"]["product_requests"] - reader.budget.remaining
                self.assertGreaterEqual(reader.budget.remaining, PRODUCT_RECOVERY)
                self.assertGreaterEqual(writer.api.budget.remaining, LEDGER_RECOVERY)
                print(f"RECOVERED_M4_BUDGET commits={commits} files={changed} product={usage} "
                      f"ledger_integrate_used={config['limits']['ledger_requests'] - writer.api.budget.remaining}")

    def test_recovered_budget_exhaustion_after_observation_revokes_without_reuse(self):
        base, f, api, service, _ = self.delivery()
        reader, writer = service()
        def exhaust_after_observation(path):
            if reader.recovered_admitted and path == f"{f.api.product}/pulls/22":
                reader.budget.remaining = reader.budget.reserve_requests
        reader.api.on_request = exhaust_after_observation
        with self.assertRaisesRegex(Blocked, "decision recording blocked"):
            record_current(reader, writer, f.context, 40, f.raw, 50)
        self.assertEqual(reader.budget.remaining, PRODUCT_RECOVERY)
        self.assertEqual(base.ledger.read()[1][22]["status"], "revoked")
        reader, writer = service()
        with self.assertRaises(ValueError):
            record_current(reader, writer, f.context, 40, f.raw, 50)
        self.assertEqual(api.merge_sends, 0)
        self.assertEqual(api.check_writes, 0)

    def test_recovered_reconciliation_budget_exhaustion_revokes_current_decision(self):
        base, f, api, service, _ = self.delivery()
        self.record(f, service)
        reader, writer = service()
        def exhaust_after_admission(path):
            if reader.recovered_admitted and path == f"{f.api.product}/pulls/22":
                reader.budget.remaining = reader.budget.reserve_requests
        reader.api.on_request = exhaust_after_admission
        outcome = reconcile_current(reader, writer, f.context, 40, f.raw)
        self.assertEqual(outcome["state"], "REVOKED")
        self.assertEqual(reader.budget.remaining, PRODUCT_RECOVERY)
        self.assertEqual(base.ledger.read()[1][22]["status"], "revoked")
        reader, writer = service()
        outcome = reconcile_current(reader, writer, f.context, 40, f.raw)
        self.assertNotEqual(outcome["state"], "CURRENT_OBSERVED")
        self.assertEqual(api.merge_sends, 0)

    def test_recovered_integration_budget_exhaustion_withholds_send_and_consumes_reservation(self):
        base, f, api, service, _ = self.delivery()
        self.record(f, service)
        reader, writer = service()
        api.after_success_check = lambda: setattr(reader.budget, "remaining", reader.budget.reserve_requests)
        outcome = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                    f.context, 40, f.raw, 50)
        self.assertEqual(outcome["state"], "BLOCKED_BEFORE_SEND")
        self.assertEqual(reader.budget.remaining, PRODUCT_RECOVERY)
        self.assertEqual(api.merge_sends, 0)
        self.assertGreater(api.check_writes, 0)
        self.assertEqual(api.checks[-1]["conclusion"], "failure")
        state = base.ledger.read()[1][22]
        self.assertEqual(state["integration"]["state"], "aborted_before_send")
        self.assertEqual(state["status"], "consumed")
        reader, writer = service()
        with self.assertRaises(ValueError):
            execute_candidate(reader, reader, api, api, writer, api.policy(),
                              f.context, 40, f.raw, 50)
        self.assertEqual(api.merge_sends, 0)


    def test_recovered_multipage_inventories_and_accumulated_signed_history(self):
        base, f, api, service, config = self.delivery()
        # 201 comments, plus multiple pages of jobs/artifacts/checks. These
        # are unrelated to the exact delivery and must not change its merit.
        f.api.comments.extend({"id": 1000 + i, "body": "unrelated discussion",
                               "user": {"id": 42, "login": "fixture-other", "type": "User"}}
                              for i in range(200))
        f.api.extra_jobs = [{"id": 1000 + i, "name": f"other-job-{i}"} for i in range(100)]
        f.api.extra_artifacts = [{"id": 1000 + i, "name": f"other-artifact-{i}"} for i in range(100)]
        api.checks.extend({"id": 1000 + i, "name": f"other-check-{i}",
                           "head_sha": f.identity["head_sha"], "app": {"id": 999},
                           "status": "completed", "conclusion": "success"} for i in range(100))
        seed = fixtures.SignedGitDecisionLedger(base.git, genesis=fixtures.git_fixture.GENESIS,
                                               keys=base.keys, incremental=True)
        for i in range(8):
            seed.append(event("observe", 100 + i, 1000 + i, review_sha256="4" * 64))
            seed.append(event("revoke", 100 + i, 1000 + i))
        self.assertEqual(len(seed.read()[2]), 16)
        self.record(f, service)
        reader, writer = service()
        self.assertEqual(reconcile_current(reader, writer, f.context, 40, f.raw)["state"],
                         "CURRENT_OBSERVED")
        reader, writer = service()
        result = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                   f.context, 40, f.raw, 50)
        self.assertEqual(result["state"], "MERGE_CONFIRMED")
        self.assertEqual(api.merge_sends, 1)
        self.assertGreaterEqual(reader.budget.remaining, PRODUCT_RECOVERY)
        self.assertGreaterEqual(writer.api.budget.remaining, LEDGER_RECOVERY)
        pages = reader.api.page_requests
        self.assertTrue(any(path.endswith("/comments") and page == 3 for path, page in pages))
        for marker in ("/jobs", "/artifacts", "/check-runs?"):
            self.assertTrue(any(marker in path and page == 2 for path, page in pages), marker)
        _, states, operations = base.ledger.read()
        self.assertEqual(states[22]["status"], "consumed")
        self.assertTrue(all(states[100 + i]["status"] == "revoked" for i in range(8)))
        self.assertGreaterEqual(len(operations), 16)
        print(f"RECOVERED_MULTIPAGE_BUDGET product={600 - reader.budget.remaining} "
              f"ledger={900 - writer.api.budget.remaining} history=16 comments=201")

    def test_capacity_refused_before_any_durable_effect(self):
        base, f, api, service, _ = self.delivery()
        before = base.git.writes
        reader, writer = service(50)
        with self.assertRaises(CapacityBlocked):
            record_current(reader, writer, f.context, 40, f.raw, 50)
        self.assertEqual(base.git.writes, before)
        self.assertEqual(base.ledger.read()[1], {})
        self.record(f, service)
        before = base.git.writes
        reader, writer = service(50)
        self.assertEqual(reconcile_current(reader, writer, f.context, 40, f.raw)["state"],
                         "BLOCKED_CAPACITY")
        reader, writer = service(350)
        with self.assertRaises(CapacityBlocked):
            execute_candidate(reader, reader, api, api, writer, api.policy(), f.context, 40, f.raw, 50)
        self.assertEqual(base.git.writes, before)
        self.assertEqual(base.ledger.read()[1][22]["status"], "decided")
        self.assertEqual(api.check_writes, 0)
        self.assertEqual(api.merge_sends, 0)

    def test_ledger_admission_counts_cold_authenticated_history(self):
        base, f, api, service, _ = self.delivery()
        self.record(f, service)
        seed = fixtures.SignedGitDecisionLedger(base.git, genesis=fixtures.git_fixture.GENESIS,
                                               keys=base.keys, incremental=True)
        for i in range(5):
            seed.append(event("observe", 100 + i, 1000 + i, review_sha256="4" * 64))
            seed.append(event("revoke", 100 + i, 1000 + i))
        before = base.git.writes
        reader, writer = service(ledger_limit=325)
        with self.assertRaises(CapacityBlocked):
            execute_candidate(reader, reader, api, api, writer, api.policy(), f.context, 40, f.raw, 50)
        self.assertEqual(base.git.writes, before)
        self.assertEqual(base.ledger.read()[1][22]["status"], "decided")
        self.assertEqual(api.check_writes, 0)
        self.assertEqual(api.merge_sends, 0)

    def test_ledger_holdback_compensates_but_absolute_exhaustion_is_unknown(self):
        for absolute in (False, True):
            with self.subTest(absolute=absolute):
                base, f, api, service, _ = self.delivery()
                self.record(f, service)
                reader, writer = service()
                api.after_success_check = lambda: setattr(writer.api.budget, "remaining",
                    0 if absolute else writer.api.budget.reserve_requests)
                outcome = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                            f.context, 40, f.raw, 50)
                self.assertEqual(outcome["state"], "BLOCKED_UNKNOWN" if absolute else "BLOCKED_BEFORE_SEND")
                self.assertEqual(api.merge_sends, 0)
                self.assertEqual(api.checks[-1]["conclusion"], "failure")
                state = base.ledger.read()[1][22]
                self.assertEqual(state["status"], "consumed")
                self.assertEqual(state["integration"]["state"], "reserved" if absolute else "aborted_before_send")
                reader, writer = service()
                with self.assertRaises(ValueError):
                    execute_candidate(reader, reader, api, api, writer, api.policy(),
                                      f.context, 40, f.raw, 50)
                self.assertEqual(api.merge_sends, 0)

    def test_shared_absolute_deadline_expires_without_send_or_false_compensation(self):
        base, f, api, service, _ = self.delivery()
        self.record(f, service)
        reader, writer = service()
        self.assertEqual(reader.budget.deadline, writer.api.budget.deadline)
        def expire():
            deadline = time.monotonic() - 1
            reader.budget.deadline = writer.api.budget.deadline = deadline
        api.after_success_check = expire
        outcome = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                    f.context, 40, f.raw, 50)
        self.assertEqual(outcome["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(api.merge_sends, 0)
        self.assertEqual(base.ledger.read()[1][22]["integration"]["state"], "reserved")
        reader, writer = service()
        with self.assertRaises(ValueError):
            execute_candidate(reader, reader, api, api, writer, api.policy(), f.context, 40, f.raw, 50)
        self.assertEqual(api.merge_sends, 0)

    def test_post_send_exhaustion_retains_signed_uncertainty_and_never_resends(self):
        base, f, api, service, _ = self.delivery()
        self.record(f, service)
        reader, writer = service()
        api.on_merge_send = lambda: setattr(reader.budget, "remaining", 1)
        outcome = execute_candidate(reader, reader, api, api, writer, api.policy(),
                                    f.context, 40, f.raw, 50)
        self.assertEqual(outcome["state"], "MERGE_OUTCOME_UNKNOWN")
        self.assertEqual(reader.budget.remaining, 0)
        self.assertEqual(api.merge_sends, 1)
        attempt = base.ledger.read()[1][22]["integration"]
        self.assertEqual(attempt["state"], "sending")
        self.assertTrue(attempt.get("review_observation"))
        reader, writer = service()
        with self.assertRaises(ValueError):
            execute_candidate(reader, reader, api, api, writer, api.policy(), f.context, 40, f.raw, 50)
        reader, writer = service()
        result = reconcile_sent(reader, writer, 22)
        self.assertEqual(result["state"], "MERGE_CONFIRMED_REVIEW_UNKNOWN")
        self.assertEqual(api.merge_sends, 1)

if __name__ == "__main__":
    unittest.main()
