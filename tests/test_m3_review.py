import copy
import json
import unittest

from src.m2_transport import Context
from src.m3_review import (
    PREFIX, build_input, load_pinned, operator_policy, select_current, verify_comment,
)


class M3ReviewTests(unittest.TestCase):
    def setUp(self):
        self.policy, operator_sha = operator_policy()
        self.identity = {"repository": "crgasparoto-br/solverskills", "pull_request": 22,
                         "issue": 23, "base_ref": "main", "base_sha": "a" * 40,
                         "head_sha": "b" * 40, "tree_sha": "c" * 40,
                         "merge_preview_sha": "d" * 40, "issue_sha256": "e" * 64}
        self.issue = {"number": 23, "title": "Fixture",
                      "body": "## Acceptance criteria\n- [ ] Must validate exact material."}
        self.files = {"head/src/check.py": "def check():\n    return True\n"}
        self.passed = ["suite::positive", "suite::negative", "suite::regression"]
        self.origin = {"run_id": 10, "run_attempt": 1, "job_id": 11, "check_id": 12,
                       "consumer_job_id": 13, "consumer_check_id": 14, "artifact_id": 15,
                       "archive_sha256": "f" * 64, "certified_at": "2026-12-14T12:00:00Z"}
        self.input = build_input(self.identity, self.issue, self.files, {}, self.passed,
                                 self.origin, Context("1" * 40, 10, 1, 22), "2" * 64, operator_sha)
        validator = load_pinned("session_review.py")
        self.report = {
            "schema_version": 1, "identity": self.input["packet"]["identity"],
            "assurance": validator.ASSURANCE, "acknowledgement": validator.ACKNOWLEDGEMENT,
            "sessions": {"implementation": "fixture-implementation-context",
                         "audit": "fixture-distinct-audit-context", "separate_context_attested": True},
            "conclusion": "approved", "blocking_findings": [], "limitations": [],
            "requirements": [
                {"candidate_key": row["candidate_key"],
                 "analysis": "Fixture-only semantic analysis explicitly binds this exact obligation.",
                 "sources": [{"path": "head/src/check.py", "start_line": 2, "end_line": 2,
                              "sha256": validator.digest(b"    return True")}],
                 "controls": [{"kind": kind, "test_case_id": "suite::" + kind,
                               "rationale": "Fixture rationale discriminates this control."}
                              for kind in ("positive", "negative", "regression")]}
                for row in self.input["packet"]["requirements"]
            ]}
        self.comment = {
            "id": 20, "body": "", "user": {"id": 255721831, "login": "crgasparoto-br", "type": "User"},
            "created_at": "2026-12-14T12:01:00Z", "updated_at": "2026-12-14T12:01:00Z",
            "url": "https://api.github.com/repos/crgasparoto-br/solverskills/issues/comments/20",
            "issue_url": "https://api.github.com/repos/crgasparoto-br/solverskills/issues/22"}
        self.envelope = {"schema_version": 1, "evidence": self.input["evidence"], "report": self.report}

    def body(self, envelope=None):
        return {**self.comment, "body": PREFIX + json.dumps(envelope or self.envelope)}

    def test_real_pinned_obligation_and_semantic_review_validator(self):
        self.assertTrue(self.report["requirements"])
        receipt = verify_comment(self.body(), self.input, self.policy)
        self.assertEqual(receipt["kind"], "REVIEW_VALIDATED_NOT_AUTHORIZATION")
        self.assertFalse(receipt["third_party_identity_proven"])
        self.assertFalse(receipt["historical_revocation_proven"])

    def test_malformed_or_non_substantive_reports_refused(self):
        mutations = (
            lambda v: v["report"].update(requirements=[]),
            lambda v: v["report"]["requirements"][0]["sources"][0].update(sha256="0" * 64),
            lambda v: v["report"]["requirements"][0]["controls"][0].update(test_case_id="absent"),
            lambda v: v["report"].update(conclusion="rejected"),
            lambda v: v["report"].update(blocking_findings=["open"]),
            lambda v: v["report"].update(limitations=["unresolved"]),
            lambda v: v["report"]["sessions"].update(separate_context_attested=False),
            lambda v: v["report"]["identity"].update(head_sha="9" * 40),
            lambda v: v["evidence"].update(archive_sha256="9" * 64),
            lambda v: v["evidence"].update(run_attempt=2),
        )
        for mutate in mutations:
            envelope = copy.deepcopy(self.envelope)
            mutate(envelope)
            with self.subTest(envelope=envelope):
                with self.assertRaises(ValueError):
                    verify_comment(self.body(envelope), self.input, self.policy)

    def test_review_must_postdate_certified_evidence_and_be_immutable(self):
        for value in ("2026-12-14T11:59:00Z", "2026-12-14T12:00:00Z"):
            with self.subTest(timestamp=value):
                with self.assertRaises(ValueError):
                    verify_comment({**self.body(), "created_at": value, "updated_at": value},
                                   self.input, self.policy)
        with self.assertRaises(ValueError):
            verify_comment({**self.body(), "updated_at": "2026-12-14T12:02:00Z"}, self.input, self.policy)
        with self.assertRaises(ValueError):
            verify_comment({**self.body(), "user": {**self.comment["user"], "id": 3}},
                           self.input, self.policy)

    def test_explicit_comment_cannot_fall_back_when_absent_edited_or_superseded(self):
        current = self.body()
        self.assertEqual(select_current([current], self.policy, 20), current)
        newer = {**current, "id": 21, "body": "SOLVERIT_SESSION_REVIEW_V1\n{}"}
        for rows in ([], [current, newer], [{**current, "updated_at": "2026-12-14T12:03:00Z"}]):
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    select_current(rows, self.policy, 20)


if __name__ == "__main__":
    unittest.main()
