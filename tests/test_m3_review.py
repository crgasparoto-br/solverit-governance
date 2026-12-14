import copy
import json
import unittest

from src.m2_transport import Context
from src.m3_review import (
    PREFIX, authenticated_implementation_provenance, build_input, load_pinned,
    operator_policy, prepare_provenance, select_current, verify_comment, verify_live,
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
        self.input = build_input(self.identity, self.issue, self.files,
                                 {"src/check.py": "fixture diff"}, self.passed,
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

    def recovery_api(self, comment=None):
        identity = self.input["packet"]["identity"]
        repo = identity["repository"]
        prefix = f"/repos/{repo}"
        base, head, preview, tree = (identity[key] for key in
                                     ("base_sha", "head_sha", "merge_preview_sha", "tree_sha"))
        middle = "7" * 40
        def commit(sha, parents, material_tree):
            return {"sha": sha, "parents": [{"sha": p} for p in parents],
                    "tree": {"sha": material_tree}}
        class API:
            def __init__(self):
                self.pr = {"number": 22, "state": "open", "draft": False, "commits": 2,
                           "changed_files": 1,
                           "base": {"ref": "main", "sha": base, "repo": {"full_name": repo}},
                           "head": {"sha": head, "repo": {"full_name": repo}},
                           "merge_commit_sha": preview}
                self.commits = [{"sha": middle}, {"sha": head}]
                self.objects = {base: commit(base, [], "6" * 40),
                                middle: commit(middle, [base], "8" * 40),
                                head: commit(head, [middle], tree),
                                preview: commit(preview, [base, head], tree)}
                self.comment = comment
                self.reads = []
                self.inventory_reads = 0
                self.drift_after = None
                self.edit_comment = False
                self.during_final_provenance = None
                self.newer = None
            def request(self, path, *, method="GET", data=None):
                assert method == "GET" and data is None
                self.reads.append(path)
                if path == prefix:
                    return {"owner": {"type": "User", "id": 255721831, "login": "crgasparoto-br"}}
                if path == f"{prefix}/pulls/22":
                    return copy.deepcopy(self.pr)
                if path == f"{prefix}/issues/comments/20":
                    if self.comment is None:
                        raise ValueError("fixture comment missing")
                    row = copy.deepcopy(self.comment)
                    if self.edit_comment:
                        row["updated_at"] = "2026-12-14T12:03:00Z"
                    return row
                assert path.startswith(prefix + "/git/commits/")
                return copy.deepcopy(self.objects[path.rsplit("/", 1)[1]])
            def pages(self, path, *, field=None):
                assert field is None
                self.reads.append(path)
                if path == f"{prefix}/issues/22/comments":
                    return copy.deepcopy([row for row in (self.comment, self.newer)
                                          if row is not None])
                assert path == f"{prefix}/pulls/22/commits"
                self.inventory_reads += 1
                if self.inventory_reads == 3 and self.during_final_provenance:
                    self.during_final_provenance(self)
                rows = self.commits
                if self.drift_after is not None and self.inventory_reads > self.drift_after:
                    rows = rows[:-1]
                return copy.deepcopy(rows)
        return API()

    def recovered_envelope(self, proof):
        envelope = copy.deepcopy(self.envelope)
        envelope["report"]["sessions"].update(
            implementation={"type": "github-implementation-provenance",
                            "original_session_unavailable": True, "github": copy.deepcopy(proof)},
            audit="https://chatgpt.com/c/fixture-distinct-audit-context")
        return envelope

    def test_recovered_prepare_and_live_use_independently_read_exact_chain(self):
        api = self.recovery_api()
        prepared = prepare_provenance(api, self.input, self.policy)
        proof = prepared["packet"]["implementation_provenance"]
        identity = self.input["packet"]["identity"]
        self.assertEqual(proof, {
            "type": "github-implementation-provenance", "repository": identity["repository"],
            "pull_request": 22, "issue": 23, "provenance_base_sha": identity["base_sha"],
            "head_sha": identity["head_sha"], "tree_sha": identity["tree_sha"],
            "commits": ["7" * 40, identity["head_sha"]],
            "handoff": {"artifact_id": 15, "digest": "sha256:" + "f" * 64}})
        self.assertNotIn("implementation_provenance", self.input["packet"])
        self.assertEqual(prepared["evidence"], self.input["evidence"])
        api.comment = self.body(self.recovered_envelope(proof))
        api.reads.clear()
        receipt = verify_live(api, self.input, self.policy, 20)
        self.assertEqual(receipt["kind"], "REVIEW_VALIDATED_NOT_AUTHORIZATION")
        self.assertFalse(receipt["third_party_identity_proven"])
        self.assertFalse(receipt["historical_revocation_proven"])
        self.assertEqual(api.reads.count(f"/repos/{identity['repository']}/git/commits/{identity['head_sha']}"), 2)
        self.assertEqual(api.reads.count(f"/repos/{identity['repository']}/pulls/22/commits"), 4)

    def test_recovered_chain_rejects_invalid_inventory_and_objects(self):
        identity = self.input["packet"]["identity"]
        base, head, preview = (identity[k] for k in ("base_sha", "head_sha", "merge_preview_sha"))
        cases = {
            "missing": lambda a: a.commits.pop(0),
            "duplicate": lambda a: a.commits[0].update(sha=head),
            "reordered": lambda a: a.commits.reverse(),
            "malformed": lambda a: a.commits[0].update(sha="invalid"),
            "wrong-count": lambda a: a.pr.update(commits=3),
            "boolean-count": lambda a: a.pr.update(commits=True),
            "oversize-count": lambda a: a.pr.update(commits=5),
            "changed-files-mismatch": lambda a: a.pr.update(changed_files=2),
            "boolean-changed-files": lambda a: a.pr.update(changed_files=True),
            "oversize-files": lambda a: a.pr.update(changed_files=5),
            "wrong-PR": lambda a: a.pr.update(number=23),
            "draft": lambda a: a.pr.update(draft=True),
            "closed": lambda a: a.pr.update(state="closed"),
            "fork": lambda a: a.pr["head"]["repo"].update(full_name="foreign/repo"),
            "moved-base": lambda a: a.pr["base"].update(sha="9" * 40),
            "moved-head": lambda a: a.pr["head"].update(sha="9" * 40),
            "merge-in-chain": lambda a: a.objects[head]["parents"].append({"sha": base}),
            "wrong-parent": lambda a: a.objects[head].update(parents=[{"sha": base}]),
            "wrong-object": lambda a: a.objects[head].update(sha="9" * 40),
            "wrong-head-tree": lambda a: a.objects[head]["tree"].update(sha="9" * 40),
            "wrong-preview-tree": lambda a: a.objects[preview]["tree"].update(sha="9" * 40),
            "wrong-preview-parents": lambda a: a.objects[preview]["parents"].reverse(),
            "inventory-drift": lambda a: setattr(a, "drift_after", 1),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                api = self.recovery_api()
                mutate(api)
                with self.assertRaises(ValueError):
                    authenticated_implementation_provenance(api, self.input, self.policy)

    def test_recovered_live_refuses_forged_or_stale_proof_and_lost_separation(self):
        proof = authenticated_implementation_provenance(self.recovery_api(), self.input, self.policy)
        mutations = {
            "repository": lambda g: g.update(repository="foreign/repo"),
            "issue": lambda g: g.update(issue=24),
            "pull": lambda g: g.update(pull_request=23),
            "base": lambda g: g.update(provenance_base_sha="9" * 40),
            "head": lambda g: g.update(head_sha="9" * 40, commits=["9" * 40]),
            "tree": lambda g: g.update(tree_sha="9" * 40),
            "chain": lambda g: g.update(commits=[g["head_sha"]]),
            "artifact": lambda g: g["handoff"].update(artifact_id=16),
            "digest": lambda g: g["handoff"].update(digest="sha256:" + "9" * 64),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                envelope = self.recovered_envelope(proof)
                mutate(envelope["report"]["sessions"]["implementation"]["github"])
                api = self.recovery_api(self.body(envelope))
                with self.assertRaises(ValueError):
                    verify_live(api, self.input, self.policy, 20)
        for key, value in (("audit", "https://github.com/owner/repo/pull/22"),
                           ("separate_context_attested", False)):
            envelope = self.recovered_envelope(proof)
            envelope["report"]["sessions"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify_live(self.recovery_api(self.body(envelope)), self.input, self.policy, 20)
        envelope = self.recovered_envelope(proof)
        envelope["report"]["sessions"]["implementation"]["original_session_unavailable"] = False
        with self.assertRaises(ValueError):
            verify_live(self.recovery_api(self.body(envelope)), self.input, self.policy, 20)

    def test_recovered_rechecks_and_does_not_trust_prepared_proof(self):
        prepared = prepare_provenance(self.recovery_api(), self.input, self.policy)
        proof = prepared["packet"]["implementation_provenance"]
        comment = self.body(self.recovered_envelope(proof))
        api = self.recovery_api(comment)
        api.drift_after = 2
        with self.assertRaises(ValueError):
            verify_live(api, prepared, self.policy, 20)
        api = self.recovery_api(comment)
        api.edit_comment = True
        with self.assertRaises(ValueError):
            verify_live(api, prepared, self.policy, 20)
        api = self.recovery_api(comment)
        api.commits.clear()
        with self.assertRaises(ValueError):
            verify_live(api, prepared, self.policy, 20)
        with self.assertRaises(ValueError):
            verify_comment(comment, self.input, self.policy)

    def test_recovered_disabled_or_unavailable_does_not_break_textual_sessions(self):
        proof = authenticated_implementation_provenance(self.recovery_api(), self.input, self.policy)
        disabled = copy.deepcopy(self.policy)
        disabled["implementation_provenance"]["mode"] = "disabled"
        comment = self.body(self.recovered_envelope(proof))
        api = self.recovery_api(comment)
        self.assertEqual(prepare_provenance(api, self.input, disabled), self.input)
        with self.assertRaises(ValueError):
            verify_live(api, self.input, disabled, 20)
        api = self.recovery_api(self.body())
        api.commits.clear()
        self.assertEqual(prepare_provenance(api, self.input, self.policy), self.input)
        api.reads.clear()
        receipt = verify_live(api, self.input, disabled, 20)
        self.assertEqual(receipt["kind"], "REVIEW_VALIDATED_NOT_AUTHORIZATION")
        self.assertFalse(any("/git/commits/" in path or path.endswith("/commits") for path in api.reads))

    def test_provenance_binds_reconstructed_artifact_and_cannot_use_stale_evidence(self):
        for field, value in (("artifact_id", 16), ("archive_sha256", "0" * 64), ("pull_number", 23)):
            changed = copy.deepcopy(self.input)
            changed["evidence"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                authenticated_implementation_provenance(self.recovery_api(), changed, self.policy)
        proof = authenticated_implementation_provenance(self.recovery_api(), self.input, self.policy)
        envelope = self.recovered_envelope(proof)
        envelope["evidence"]["run_attempt"] = 2
        with self.assertRaises(ValueError):
            verify_live(self.recovery_api(self.body(envelope)), self.input, self.policy, 20)

    def test_review_changed_during_final_provenance_is_not_returned(self):
        proof = authenticated_implementation_provenance(self.recovery_api(), self.input, self.policy)
        comment = self.body(self.recovered_envelope(proof))
        for change in ("edit", "delete", "supersede"):
            with self.subTest(change=change):
                api = self.recovery_api(comment)
                def mutate(a):
                    if change == "edit":
                        a.comment = {**a.comment, "updated_at": "2026-12-14T12:03:00Z"}
                    elif change == "delete":
                        a.comment = None
                    else:
                        a.newer = {**a.comment, "id": 21, "body": PREFIX + "{}"}
                api.during_final_provenance = mutate
                with self.assertRaises(ValueError):
                    verify_live(api, self.input, self.policy, 20)
                self.assertEqual(api.inventory_reads, 4)

    def test_recovered_requires_exact_json_numeric_types(self):
        proof = authenticated_implementation_provenance(self.recovery_api(), self.input, self.policy)
        for field in ("pull_request", "issue", "artifact_id"):
            envelope = self.recovered_envelope(proof)
            declared = envelope["report"]["sessions"]["implementation"]["github"]
            location = declared["handoff"] if field == "artifact_id" else declared
            location[field] = float(location[field])
            # Python mapping equality used to accept these equivalent numbers.
            self.assertEqual(declared, proof)
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_live(self.recovery_api(self.body(envelope)), self.input, self.policy, 20)
        for field in ("pull_number", "artifact_id", "run_attempt"):
            envelope = self.recovered_envelope(proof)
            envelope["evidence"][field] = float(envelope["evidence"][field])
            with self.subTest(evidence=field), self.assertRaises(ValueError):
                verify_live(self.recovery_api(self.body(envelope)), self.input, self.policy, 20)

    def test_recovery_shape_limit_and_stale_prepare_proof(self):
        api = self.recovery_api()
        prepared = prepare_provenance(api, self.input, self.policy)
        api.commits.clear()
        self.assertNotIn("implementation_provenance",
                         prepare_provenance(api, prepared, self.policy)["packet"])
        api = self.recovery_api()
        four_files = copy.deepcopy(self.input)
        four_files["packet"]["diffs"] = {str(i): "fixture diff" for i in range(4)}
        api.pr["changed_files"] = 4
        # Two commits plus four changed files are deliberately outside the
        # recovered route's M4-compatible shape; no object walk should begin.
        with self.assertRaisesRegex(ValueError, "supported material shape"):
            authenticated_implementation_provenance(api, four_files, self.policy)
        self.assertFalse(any("/git/commits/" in p for p in api.reads))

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
