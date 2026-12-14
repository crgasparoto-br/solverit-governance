import hashlib
import tempfile
import unittest
from pathlib import Path

from src.m2_wheelhouse import (
    IMAGE, LOCKS, seal_wheels, stage_command, verified_lock_hashes, verify_wheels,
)


class M2WheelhouseTests(unittest.TestCase):
    def test_vendored_sources_match_pinned_git_blobs(self):
        self.assertGreater(len(verified_lock_hashes()), 0)

    def test_staging_uses_only_fixed_locks_and_pinned_image(self):
        command = stage_command(Path("/tmp/m2-wheels"), 1000, 1000)
        self.assertIn(IMAGE, command)
        self.assertIn("--require-hashes", command)
        self.assertIn("--only-binary=:all:", command)
        self.assertIn("--pull=never", command)
        self.assertEqual(command.count("--mount"), 2)
        self.assertIn("--read-only", command)
        self.assertIn("1000:1000", command)
        for name in LOCKS:
            self.assertIn("/locks/" + name, command)
        with self.assertRaises(ValueError):
            stage_command(Path("/tmp/m2-wheels"), 0, 0)

    def test_wheelhouse_rejects_missing_modified_or_unexpected_wheels(self):
        payload = b"fixture"
        expected = {hashlib.sha256(payload).hexdigest()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                verify_wheels(root, expected)
            wheel = root / "fixture.whl"
            wheel.write_bytes(payload)
            verify_wheels(root, expected)
            wheel.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify_wheels(root, expected)
            wheel.write_bytes(payload)
            (root / "extra.txt").write_bytes(payload)
            with self.assertRaises(ValueError):
                verify_wheels(root, expected)

    def test_sealed_wheelhouse_is_readable_by_unprivileged_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "wheels"
            root.mkdir(mode=0o700)
            wheel = root / "fixture.whl"
            wheel.write_bytes(b"fixture")
            try:
                seal_wheels(root, {hashlib.sha256(b"fixture").hexdigest()})
                self.assertEqual(root.stat().st_mode & 0o777, 0o555)
                self.assertEqual(wheel.stat().st_mode & 0o777, 0o444)
            finally:
                root.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
