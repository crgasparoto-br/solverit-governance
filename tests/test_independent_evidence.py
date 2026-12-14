import json
import tempfile
import unittest
from pathlib import Path

from src.independent_evidence import DecisionStore, EvidenceBlocked, load_policy


ROOT = Path(__file__).resolve().parents[1]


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


if __name__ == "__main__":
    unittest.main()
