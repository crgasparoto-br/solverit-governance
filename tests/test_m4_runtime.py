import unittest

from src.m2_transport import ADMIN, OPERATOR_ID
from src.m4_backend import load_backend
from src.m4_integration import load_integration
from src.m4_runtime import activation, dispatch, load_runtime, ProductEffect, workflow_context
from src.signed_ledger import SignedGitDecisionLedger
import test_m4_integration as integration_fixture
import test_decision_ledger as git_fixture


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.env = {"GITHUB_REPOSITORY": ADMIN, "GITHUB_REF": "refs/heads/main",
                    "GITHUB_ACTOR_ID": str(OPERATOR_ID), "GITHUB_EVENT_NAME": "schedule",
                    "GITHUB_SHA": "a" * 40, "GITHUB_WORKFLOW_SHA": "a" * 40, "M4_MODE": "scan"}

    def test_inactive_preflight_and_schedule_never_integrates(self):
        self.assertFalse(activation(load_runtime(), load_backend(), load_integration(),
                                    {"enabled": False, "app_id": None}, self.env))
        with self.assertRaises(ValueError):
            activation(load_runtime(), load_backend(), load_integration(),
                       {"enabled": False, "app_id": None},
                       {**self.env, "M4_RUNTIME_ENABLED": "true"})
        with self.assertRaises(ValueError):
            workflow_context({**self.env, "M4_MODE": "integrate"})
        with self.assertRaises(ValueError):
            workflow_context({**self.env, "GITHUB_REF": "refs/heads/feat"})

    def test_real_dispatch_record_scan_integrate_and_recovery(self):
        base = integration_fixture.IntegrationTests("test_inactive_default_never_calls_external_api")
        base.setUp()
        self.addCleanup(base.doCleanups)
        f, api = base.fixture, base.api
        ledger = SignedGitDecisionLedger(git_fixture.GitApi(), genesis=git_fixture.GENESIS,
                                         keys=base.base.keys)
        def invoke(mode, pull=0, run=0, attempt=0, artifact=0, comment=0):
            return dispatch(api, api, api if mode == "integrate" else None,
                            api if mode == "integrate" else None, ledger, base.policy,
                            f.context.admin_sha, mode, pull, run, attempt, artifact, comment,
                            lambda number: f.raw if number == 40 else b"invalid")
        self.assertEqual(invoke("record", 22, f.context.run_id, f.context.attempt, 40, 50)["kind"],
                         "M4_LEDGER_RECORD_NOT_AUTHORIZATION")
        self.assertEqual(invoke("scan")["results"][0]["state"], "CURRENT_OBSERVED")
        self.assertEqual(api.merge_sends, 0)
        self.assertEqual(api.check_writes, 0)
        self.assertEqual(invoke("integrate", 22, f.context.run_id, f.context.attempt, 40, 50)["state"],
                         "MERGE_CONFIRMED")
        self.assertEqual(invoke("recover", 22)["state"], "MERGE_CONFIRMED")
        self.assertEqual(invoke("scan")["results"], [])
        self.assertEqual(api.merge_sends, 1)

    def test_effect_roles_reject_cross_role_write(self):
        class Never:
            def request(self, *args, **kwargs):
                raise AssertionError("unexpected API call")
        for mode, path, method in (
            ("check", "/repos/crgasparoto-br/solverskills/pulls/22/merge", "PUT"),
            ("merge", "/repos/crgasparoto-br/solverskills/check-runs", "POST"),
            ("merge", "/repos/other/repo/pulls/22/merge", "PUT"),
        ):
            with self.subTest(mode=mode, path=path), self.assertRaises(ValueError):
                ProductEffect(Never(), mode).request(path, method=method, data={})


if __name__ == "__main__":
    unittest.main()
