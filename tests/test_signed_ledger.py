import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.controller import Blocked
from src.decision_ledger import GitDecisionLedger
from src.m4_record import event, observe_current, record_current, revoke_known
from src.m3_review import collect_input, operator_policy
from src.signed_ledger import Ed25519Events, SignedGitDecisionLedger
from test_decision_ledger import GENESIS, GitApi
from test_m2_transport import M3IntegratedTransportTests


class SignedLedgerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ledger-test-")
        self.addCleanup(self.directory.cleanup)
        path = Path(self.directory.name)
        self.private = path / "key.pem"
        public = path / "key.der"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                        "-out", str(self.private)], check=True, capture_output=True)
        self.private.chmod(0o600)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(self.private), "-pubout",
                        "-outform", "DER", "-out", str(public)], check=True, capture_output=True)
        self.public = public.read_bytes()
        self.pin = hashlib.sha256(self.public).hexdigest()
        self.keys = Ed25519Events(self.public, self.pin, self.private)
        self.api = GitApi()
        self.ledger = SignedGitDecisionLedger(self.api, genesis=GENESIS, keys=self.keys)

    def observation(self, comment=11, digest="4" * 64):
        return event("observe", 22, comment, review_sha256=digest)

    def decision(self, comment=11, digest="4" * 64):
        return event("decision", 22, comment, identity_sha256="1" * 64,
                     policy_sha256="2" * 64, evidence_sha256="3" * 64, review_sha256=digest)

    def test_authenticated_read_without_private_key_and_wrong_pin(self):
        self.ledger.append(self.observation())
        self.ledger.append(self.decision())
        reader = SignedGitDecisionLedger(
            self.api, genesis=GENESIS, keys=Ed25519Events(self.public, self.pin))
        self.assertEqual(reader.read()[1][22]["decision"], self.decision())
        with self.assertRaises(Blocked):
            Ed25519Events(self.public, "0" * 64)
        with self.assertRaises(Blocked):
            reader.append(self.observation(12))

    def test_signature_binds_parent_and_rejects_unsigned_history(self):
        raw = self.ledger.encode_event(self.observation(), GENESIS)
        self.assertEqual(self.ledger.decode_event(raw, GENESIS), self.observation())
        with self.assertRaises(Blocked):
            self.ledger.decode_event(raw, "b" * 40)
        GitDecisionLedger(self.api, genesis=GENESIS).append(
            {"version": 1, "kind": "observe", "operation": "1" * 32,
             "pull_request": 22, "comment_id": 11})
        with self.assertRaises(Blocked):
            self.ledger.read()

    def test_observation_digest_and_revocation_are_monotonic(self):
        with self.assertRaisesRegex(Blocked, "prior observation"):
            self.ledger.append(self.decision())
        self.ledger.append(self.observation())
        with self.assertRaisesRegex(Blocked, "prior observation"):
            self.ledger.append(self.decision(digest="9" * 64))
        self.ledger.append(self.decision())
        revoke_known(self.ledger, 22, 11)
        self.ledger.append(self.decision())  # same operation does not resurrect it
        self.assertEqual(self.ledger.read()[1][22]["status"], "revoked")
        self.ledger.append(self.observation(12))
        self.ledger.append(self.decision(12))
        self.assertEqual(self.ledger.read()[1][22]["watermark"], 12)

    def test_record_current_executes_real_m2_m3_and_signed_history(self):
        fixture = M3IntegratedTransportTests("test_completed_m2_zip_to_substantive_current_review")
        fixture.setUp()
        inp = collect_input(fixture.api, fixture.context, 40, fixture.raw)
        fixture.api.comments = [fixture.make_review(inp)]
        result = record_current(fixture.api, self.ledger, fixture.context, 40, fixture.raw, 50)
        self.assertEqual(result["kind"], "M4_LEDGER_RECORD_NOT_AUTHORIZATION")
        self.assertEqual(self.ledger.read()[1][22]["status"], "decided")
        # Lost acknowledgement replay cannot create another event.
        self.assertEqual(record_current(fixture.api, self.ledger, fixture.context, 40,
                                       fixture.raw, 50)["operation"], result["operation"])
        fixture.api.comments.append({**fixture.api.comments[0], "id": 51,
                                     "url": fixture.api.comments[0]["url"].replace("/50", "/51")})
        policy, _ = operator_policy()
        observe_current(fixture.api, self.ledger, "crgasparoto-br/solverskills", 22, policy)
        fixture.api.comments.pop()
        with self.assertRaises(Blocked):
            record_current(fixture.api, self.ledger, fixture.context, 40, fixture.raw, 50)
        state = self.ledger.read()[1][22]
        self.assertEqual(state["watermark"], 51)
        self.assertEqual(state["status"], "revoked")

    def test_invalid_m3_revokes_observed_review_and_cannot_reuse_it(self):
        fixture = M3IntegratedTransportTests("test_completed_m2_zip_to_substantive_current_review")
        fixture.setUp()
        inp = collect_input(fixture.api, fixture.context, 40, fixture.raw)
        valid = fixture.make_review(inp)
        fixture.api.comments = [{**valid, "body": valid["body"].replace('"approved"', '"rejected"')}]
        with self.assertRaises(Blocked):
            record_current(fixture.api, self.ledger, fixture.context, 40, fixture.raw, 50)
        self.assertEqual(self.ledger.read()[1][22]["status"], "revoked")
        fixture.api.comments = [valid]
        with self.assertRaises(ValueError):
            record_current(fixture.api, self.ledger, fixture.context, 40, fixture.raw, 50)



    def test_incremental_signed_prefix_requires_live_ref_and_authenticated_suffix(self):
        self.ledger.append(self.observation())
        first = self.api.head
        reader = SignedGitDecisionLedger(self.api, genesis=GENESIS, keys=self.keys, incremental=True)
        head, state, operations = reader.read()
        self.assertEqual(head, first)
        state[22]["watermark"] = 999
        operations.clear()
        with patch.object(self.api, "request", wraps=self.api.request) as reads:
            _, state, operations = reader.read()
            self.assertEqual(reads.call_count, 2)  # two live ref observations
        self.assertEqual(state[22]["watermark"], 11)
        self.assertEqual(len(operations), 1)

        self.ledger.append(self.decision())
        second = self.api.head
        with patch.object(self.api, "request", wraps=self.api.request) as reads:
            self.assertEqual(reader.read()[1][22]["status"], "decided")
            self.assertEqual(reads.call_count, 5)  # one new signed event + live refs

        self.api.head = first
        with self.assertRaisesRegex(Blocked, "diverges from verified prefix"):
            reader.read()
        self.api.head = second
        revoke_known(self.ledger, 22, 11)
        third = self.api.head
        commit = self.api.objects[("commits", third)]
        tree = self.api.objects[("trees", commit["tree"]["sha"])]
        blob = self.api.objects[("blobs", tree["tree"][0]["sha"])]
        content = blob["content"]
        blob["content"] = base64.b64encode(b"tampered").decode()
        with self.assertRaises(Blocked):
            reader.read()
        blob["content"] = content
        self.assertEqual(reader.read()[1][22]["status"], "revoked")
        # A restarted reader has no prefix and must authenticate all events.
        restart = SignedGitDecisionLedger(self.api, genesis=GENESIS, keys=self.keys, incremental=True)
        with patch.object(self.api, "request", wraps=self.api.request) as reads:
            self.assertEqual(restart.read()[1][22]["status"], "revoked")
            self.assertEqual(reads.call_count, 11)

    def test_incremental_replay_does_not_publish_prefix_on_ref_change(self):
        self.ledger.append(self.observation())
        first = self.api.head
        reader = SignedGitDecisionLedger(self.api, genesis=GENESIS, keys=self.keys, incremental=True)
        reader.read()
        self.ledger.append(self.decision())
        second = self.api.head
        with patch.object(reader, "head", side_effect=[second, first]):
            with self.assertRaisesRegex(Blocked, "ref changed"):
                reader.read()
        with patch.object(self.api, "request", wraps=self.api.request) as reads:
            self.assertEqual(reader.read()[1][22]["status"], "decided")
            self.assertEqual(reads.call_count, 5)

if __name__ == "__main__":
    unittest.main()
