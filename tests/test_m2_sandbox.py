import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from src.m2_sandbox import git_env, load_sandbox, run, stage_material, write_local_manifest


class M2SandboxTests(unittest.TestCase):
    def test_exact_commit_and_tree_staged_without_worktree_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.email", "test@example.invalid"], check=True)
            (source / "file").write_text("committed")
            subprocess.run(["git", "-C", str(source), "add", "file"], check=True)
            subprocess.run(["git", "-C", str(source), "commit", "-qm", "test"], check=True)
            head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True).strip()
            hook = source / ".git" / "hooks" / "post-checkout"
            hook.write_text(f"#!/bin/sh\ntouch {root / 'hook-ran'}\n")
            hook.chmod(0o755)
            (source / "file").write_text("uncommitted")
            (source / "extra").write_text("untracked")
            stage_material(source, root / "staged", head, tree)
            self.assertEqual((root / "staged" / "file").read_text(), "committed")
            self.assertFalse((root / "staged" / "extra").exists())
            self.assertFalse((root / "hook-ran").exists())
            with self.assertRaisesRegex(ValueError, "differs"):
                stage_material(source, root / "wrong", head, "0" * 40)
            with self.assertRaisesRegex(ValueError, "object IDs"):
                stage_material(source, root / "invalid", "HEAD", tree)

    def test_checkout_rejects_git_attribute_content_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.email", "test@example.invalid"], check=True)
            (source / ".gitattributes").write_text("file ident\n")
            (source / "file").write_text("$Id$\n")
            subprocess.run(["git", "-C", str(source), "add", "."], check=True)
            subprocess.run(["git", "-C", str(source), "commit", "-qm", "test"], check=True)
            head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True).strip()
            with self.assertRaisesRegex(ValueError, "checkout differs"):
                stage_material(source, root / "staged", head, tree)

    def test_git_environment_does_not_inherit_candidate_or_runner_variables(self):
        with patch.dict(os.environ, {"GIT_CONFIG_COUNT": "1", "GITHUB_TOKEN": "secret"}):
            env = git_env(Path("/tmp"))
        self.assertNotIn("GIT_CONFIG_COUNT", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")

    def test_pinned_sandbox_enforces_isolation(self):
        sandbox = load_sandbox()
        args = sandbox.docker_args(
            Path("/tmp/source"), Path("/tmp/locks"), Path("/tmp/wheels"),
            Path("/tmp/result"), "a" * 40,
        )
        self.assertIn("--network", args)
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertIn("--read-only", args)
        self.assertEqual(sum("readonly" in value for value in args), 3)
        self.assertIn("65534:65534", args)

    def test_local_manifest_binds_receipt_and_does_not_claim_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = root / "main-test-containment.json"
            receipt.write_bytes(b"receipt")
            write_local_manifest(root, "a" * 40, "b" * 40)
            manifest = json.loads((root / "local-material.json").read_text())
            self.assertEqual(manifest, {
                "kind": "local-sandbox-not-authenticated",
                "head_sha": "a" * 40,
                "tree_sha": "b" * 40,
                "receipt_sha256": hashlib.sha256(b"receipt").hexdigest(),
            })
            with self.assertRaises(FileExistsError):
                write_local_manifest(root, "a" * 40, "b" * 40)

    def test_run_exports_package_only_after_successful_collection(self):
        sandbox = load_sandbox()

        def collect(_material, _locks, _wheels, _result, evidence, _head, _targets):
            (evidence / sandbox.LOG).write_text("passed")
            (evidence / sandbox.XML).write_text("<testsuite/>")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                patch("src.m2_sandbox.load_sandbox", return_value=sandbox),
                patch("src.m2_sandbox.verified_lock_hashes", return_value=set()),
                patch("src.m2_sandbox.verify_wheels"),
                patch("src.m2_sandbox.stage_material"),
                patch("src.m2_sandbox.result_mount", return_value=nullcontext()),
                patch.object(sandbox, "select_test_targets", return_value=sandbox.TEST_TARGETS),
                patch.object(sandbox, "collect_isolated", side_effect=collect),
            ):
                output = root / "success"
                run(root, "a" * 40, "b" * 40, root, output)
                self.assertEqual(
                    {p.name for p in output.iterdir()},
                    {sandbox.LOG, sandbox.XML, "main-test-containment.json", "local-material.json"},
                )
                sandbox.require_receipt(output, "a" * 40)
                (output / sandbox.LOG).write_text("tampered")
                with self.assertRaisesRegex(ValueError, "receipt differs"):
                    sandbox.require_receipt(output, "a" * 40)
                with patch.object(sandbox, "collect_isolated", side_effect=ValueError("test failed")):
                    failed = root / "failed"
                    with self.assertRaisesRegex(ValueError, "test failed"):
                        run(root, "a" * 40, "b" * 40, root, failed)
                    self.assertFalse((failed / "local-material.json").exists())


if __name__ == "__main__":
    unittest.main()
