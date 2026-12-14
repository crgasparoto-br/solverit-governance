import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from src.controller import Blocked
from src.m3_review import collect_input
from src.m4_backend import BoundedApi, RequestBudget, load_backend, open_candidate_service, open_reader
from src.m4_record import record_current
from src.m4_reconcile import block_known, reconcile_current
from src.signed_ledger import Ed25519Events, SignedGitDecisionLedger
import test_decision_ledger as git_fixture
import test_m2_transport as transport_fixture


class CountingGit(git_fixture.GitApi):
    def __init__(self):
        super().__init__()
        self.writes = 0
        self.patches = 0
        self.unreadable = False

    def request(self, path, *, method="GET", data=None):
        if method == "GET" and self.unreadable:
            raise OSError("fixture ledger unavailable")
        if method != "GET":
            self.writes += 1
        if method == "PATCH":
            self.patches += 1
        return super().request(path, method=method, data=data)


class PagedProduct:
    """Adapt fixture responses to the actual REST pagination contract."""

    def __init__(self, api):
        self.api = api
        self.on_request = None
        self.page_requests = []

    def request(self, path, *, method="GET", data=None):
        if method != "GET" or data is not None:
            raise AssertionError("product mutation attempted")
        if self.on_request is not None:
            self.on_request(path)
        if "per_page=100&page=" not in path:
            return self.api.request(path)
        base, page = path.rsplit("per_page=100&page=", 1)
        base = base[:-1]
        page = int(page)
        if page < 1:
            raise AssertionError("invalid fixture page")
        self.page_requests.append((base, page))
        field = ("jobs" if base.endswith("/jobs") else "artifacts" if base.endswith("/artifacts")
                 else "check_runs" if "/check-runs?" in base else None)
        rows = self.api.pages(base, field=field)
        batch = rows[(page - 1) * 100:page * 100]
        return {"total_count": len(rows), field: batch} if field else batch


class M4ReconciliationTests(unittest.TestCase):
    def setup_ledger(self):
        directory = tempfile.TemporaryDirectory(prefix="m4b-fixture-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        key = self.path / "private.pem"
        public = self.path / "public.der"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                       check=True, capture_output=True)
        key.chmod(0o600)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER",
                        "-out", str(public)], check=True, capture_output=True)
        self.private, self.der = key, public.read_bytes()
        self.pin = hashlib.sha256(self.der).hexdigest()
        self.keys = Ed25519Events(self.der, self.pin, key)
        self.git = CountingGit()
        self.ledger = SignedGitDecisionLedger(self.git, genesis=git_fixture.GENESIS, keys=self.keys)

    def setUp(self):
        self.setup_ledger()
        self.fixture = transport_fixture.M3IntegratedTransportTests(
            "test_completed_m2_zip_to_substantive_current_review")
        self.fixture.setUp()
        f = self.fixture
        inp = collect_input(f.api, f.context, 40, f.raw)
        f.api.comments = [f.make_review(inp)]
        record_current(f.api, self.ledger, f.context, 40, f.raw, 50)

    def reconcile(self, *, raw=True):
        f = self.fixture
        return reconcile_current(f.api, self.ledger, f.context,
                                 40 if raw else None, f.raw if raw else None)

    def test_current_decision_is_revalidated_without_writing_a_new_one(self):
        writes = self.git.writes
        observation = self.reconcile()
        self.assertEqual(observation["state"], "CURRENT_OBSERVED")
        self.assertEqual(observation["kind"], "M4_RECONCILIATION_NOT_AUTHORIZATION")
        self.assertEqual(self.git.writes, writes)

    def test_deleted_review_revokes_and_restart_cannot_restore_old_decision(self):
        comments = self.fixture.api.comments.copy()
        self.fixture.api.comments = []
        self.assertEqual(self.reconcile()["state"], "REVOKED")
        self.fixture.api.comments = comments
        self.ledger = SignedGitDecisionLedger(self.git, genesis=git_fixture.GENESIS, keys=self.keys)
        self.assertEqual(self.reconcile()["state"], "REVOKED")
        self.assertEqual(self.ledger.read()[1][22]["status"], "revoked")

    def test_issue_change_is_blocking(self):
        self.fixture.api.issue["body"] += "\n- [ ] Must validate another condition."
        self.assertEqual(self.reconcile()["state"], "REVOKED")

    def test_missing_prior_evidence_revokes_a_current_decision(self):
        self.assertEqual(self.reconcile(raw=False)["state"], "REVOKED")
        self.assertEqual(self.ledger.read()[1][22]["status"], "revoked")

    def test_deleted_review_with_uncertain_revocation_never_repeats_patch(self):
        self.fixture.api.comments = []
        self.git.fail_before_write = True
        before = self.git.patches
        self.assertEqual(self.reconcile()["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(self.git.patches, before + 1)

    def test_revocation_unavailable_has_unknown_status_and_no_retry(self):
        self.git.fail_before_write = True
        before = self.git.patches
        observation = self.reconcile(raw=False)
        self.assertEqual(observation["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(observation["reason"], "revocation_unconfirmed")
        self.assertEqual(self.git.patches, before + 1)

    def test_ledger_read_unavailable_never_attempts_write(self):
        self.git.unreadable = True
        before = self.git.writes
        observation = self.reconcile()
        self.assertEqual(observation["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(self.git.writes, before)

    def test_unexpected_error_is_not_hidden_or_compensated(self):
        before = self.git.writes
        with patch("src.m4_reconcile.collect_input", side_effect=RuntimeError("programming error")):
            with self.assertRaisesRegex(RuntimeError, "programming error"):
                self.reconcile()
        with patch.object(self.ledger, "read", side_effect=RuntimeError("programming error")):
            with self.assertRaisesRegex(RuntimeError, "programming error"):
                self.reconcile()
        with patch("src.m4_reconcile.revoke_known", side_effect=RuntimeError("programming error")):
            with self.assertRaisesRegex(RuntimeError, "programming error"):
                block_known(self.ledger, 22, 50, "test")
        self.assertEqual(self.git.writes, before)

    def test_pinned_floor_blocks_rollback_even_with_valid_signed_ancestor(self):
        floor = self.git.head
        self.ledger = SignedGitDecisionLedger(self.git, genesis=git_fixture.GENESIS,
                                               minimum_head=floor, keys=self.keys)
        self.assertEqual(self.ledger.read()[0], floor)
        self.git.head = git_fixture.GENESIS
        with self.assertRaisesRegex(Blocked, "pinned history floor"):
            self.ledger.read()
        writes = self.git.writes
        self.assertEqual(self.reconcile()["state"], "BLOCKED_UNKNOWN")
        self.assertEqual(self.git.writes, writes)

    def test_policy_pins_and_bounded_reader_are_inactive_by_default(self):
        config = load_backend()
        self.assertFalse(config["enabled"])
        with self.assertRaises(ValueError):
            open_reader(self.git, config, deadline=time.monotonic() + 20)
        config.update(enabled=True, genesis=git_fixture.GENESIS, minimum_head=self.git.head,
                      public_key_der_hex=self.der.hex(), public_key_sha256=self.pin,
                      writer_app_id=111, writer_installation_id=222, writer_ruleset_id=333)
        path = self.path / "policy.json"
        path.write_text(json.dumps(config))
        config = load_backend(path)
        reader = open_reader(self.git, config, deadline=time.monotonic() + 20)
        self.assertEqual(reader.read()[1][22]["status"], "decided")
        product, writer = open_candidate_service(PagedProduct(self.fixture.api), self.git, config,
                                                 private_key=self.private)
        self.assertEqual(writer.read()[0], self.git.head)
        before = self.git.writes
        f = self.fixture
        outcome = reconcile_current(product, writer, f.context, 40, f.raw)
        self.assertEqual(outcome["state"], "CURRENT_OBSERVED")
        self.assertEqual(self.git.writes, before)
        self.assertLess(product.budget.remaining, config["limits"]["product_requests"])
        self.assertLess(writer.api.budget.remaining, config["limits"]["ledger_requests"])
        config["public_key_sha256"] = "0" * 64
        path.write_text(json.dumps(config))
        with self.assertRaises(ValueError):
            load_backend(path)

    def test_product_writes_and_ledger_force_update_never_reach_api(self):
        deadline = time.monotonic() + 20
        reader = BoundedApi(self.git, RequestBudget(1, deadline),
                            repository="crgasparoto-br/solverskills")
        with self.assertRaises(ValueError):
            reader.request("/repos/crgasparoto-br/solverskills/pulls/22/merge", method="PUT", data={})
        ledger = BoundedApi(self.git, RequestBudget(1, deadline),
                            repository="crgasparoto-br/solverit-governance", ledger=True, allow_write=True)
        with self.assertRaises(ValueError):
            ledger.request("/repos/crgasparoto-br/solverit-governance/git/refs/heads/solverit-decision-ledger",
                           method="PATCH", data={"sha": "a" * 40, "force": True})
        path = "/repos/crgasparoto-br/solverit-governance/git/ref/heads/solverit-decision-ledger"
        ledger.request(path)
        with self.assertRaisesRegex(Blocked, "budget"):
            ledger.request(path)


if __name__ == "__main__":
    unittest.main()
