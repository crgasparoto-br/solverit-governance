"""Local, non-authoritative M2 sandbox checkpoint.

The caller must authenticate the commit and tree independently. Outputs from
this command are not an authenticated Actions artifact or an approval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import types
from contextlib import contextmanager
from pathlib import Path

try:
    from .m2_wheelhouse import SANDBOX_SHA, VENDOR, git_blob_sha, verified_lock_hashes, verify_wheels
except ImportError:
    from m2_wheelhouse import SANDBOX_SHA, VENDOR, git_blob_sha, verified_lock_hashes, verify_wheels


SHA = re.compile(r"[0-9a-f]{40}\Z")
GIT = "/usr/bin/git"


def git_env(home: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def git(args: list[str], home: Path) -> str:
    return subprocess.check_output(
        [GIT, *args], env=git_env(home), text=True, stderr=subprocess.PIPE, timeout=120
    ).strip()


def verify_checkout(material: Path, head: str, home: Path) -> None:
    entries = subprocess.check_output(
        [GIT, "-C", str(material), "ls-tree", "-rz", "--full-tree", head],
        env=git_env(home), stderr=subprocess.PIPE, timeout=120,
    )
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, kind, expected = header.split(b" ")
        if (kind != b"blob" or mode not in {b"100644", b"100755", b"120000"}
                or not SHA.fullmatch(expected.decode("ascii"))
                or any(part in {b"", b".", b".."} for part in name.split(b"/"))):
            raise ValueError("material tree contains an unsupported entry")
        path = os.path.join(os.fsencode(material), name)
        info = os.lstat(path)
        if mode == b"120000":
            if not stat.S_ISLNK(info.st_mode):
                raise ValueError("material checkout differs from its tree")
            raw = os.readlink(path)
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False)
        else:
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or bool(info.st_mode & 0o111) != (mode == b"100755")):
                raise ValueError("material checkout differs from its tree")
            actual = hashlib.sha1(b"blob " + str(info.st_size).encode() + b"\0", usedforsecurity=False)
            with open(path, "rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    actual.update(chunk)
        if actual.hexdigest().encode("ascii") != expected:
            raise ValueError("material checkout differs from its tree")


def stage_material(source: Path, destination: Path, head: str, tree: str) -> None:
    if not SHA.fullmatch(head) or not SHA.fullmatch(tree):
        raise ValueError("material commit and tree must be exact Git object IDs")
    if not source.is_absolute() or not source.is_dir() or destination.exists():
        raise ValueError("material source or destination is invalid")
    home = destination.parent
    git(["init", "--quiet", str(destination)], home)
    git([
        "-C", str(destination), "-c", "protocol.file.allow=always", "fetch",
        "--quiet", "--no-tags", "--depth=1", "--", str(source), head,
    ], home)
    actual_head = git(["-C", str(destination), "rev-parse", "--verify", "FETCH_HEAD^{commit}"], home)
    actual_tree = git(["-C", str(destination), "rev-parse", "--verify", "FETCH_HEAD^{tree}"], home)
    if (actual_head, actual_tree) != (head, tree):
        raise ValueError("staged material commit or tree differs from the expected identity")
    git([
        "-C", str(destination), "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
        "-c", "core.symlinks=true", "checkout", "--quiet", "--detach", head,
    ], home)
    if git(["-C", str(destination), "status", "--porcelain", "--untracked-files=all"], home):
        raise ValueError("staged material is not clean")
    verify_checkout(destination, head, home)


def load_sandbox():
    verified_lock_hashes()
    path = VENDOR / "scripts" / "run_main_evidence_tests.py"
    raw = path.read_bytes()
    if git_blob_sha(raw) != SANDBOX_SHA:
        raise ValueError("pinned sandbox changed before loading")
    module = types.ModuleType("m2_pinned_sandbox")
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


@contextmanager
def result_mount(sandbox, path: Path):
    sudo_mode = "-n" if os.environ.get("GITHUB_ACTIONS") == "true" else "-A"
    subprocess.run([
        "/usr/bin/sudo", sudo_mode, "/usr/bin/mount", "-t", "tmpfs", "-o",
        f"size={sandbox.MAX_RESULT_BYTES},nr_inodes={sandbox.MAX_RESULT_INODES},"
        "mode=1777,nosuid,nodev,noexec", "tmpfs", str(path),
    ], check=True, timeout=25)
    try:
        sandbox.verify_result_mount(path)
        yield
    finally:
        subprocess.run(["/usr/bin/sudo", sudo_mode, "/usr/bin/umount", str(path)], check=True, timeout=25)


def write_local_manifest(evidence: Path, head: str, tree: str) -> None:
    receipt = evidence / "main-test-containment.json"
    manifest = {
        "kind": "local-sandbox-not-authenticated",
        "head_sha": head,
        "tree_sha": tree,
        "receipt_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest(),
    }
    with (evidence / "local-material.json").open("x", encoding="utf-8") as out:
        json.dump(manifest, out, sort_keys=True)


def run(source: Path, head: str, tree: str, wheels: Path, evidence: Path) -> None:
    sandbox = load_sandbox()
    verify_wheels(wheels, verified_lock_hashes())
    paths = (source, wheels, evidence, VENDOR)
    if any(not path.is_absolute() or "," in str(path.resolve()) or "\n" in str(path.resolve()) for path in paths):
        raise ValueError("sandbox paths must be absolute and valid Docker mount paths")
    if evidence.exists() or evidence.is_symlink():
        raise ValueError("evidence directory must not already exist")
    evidence.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="solverit-m2-") as directory:
        root = Path(directory)
        material = root / "material"
        stage_material(source, material, head, tree)
        targets = sandbox.select_test_targets(material)
        result = root / "result"
        result.mkdir()
        with result_mount(sandbox, result):
            sandbox.collect_isolated(material, VENDOR, wheels, result, evidence, head, targets)
        with (evidence / "main-test-containment.json").open("x", encoding="utf-8") as out:
            json.dump(sandbox.receipt(evidence, head, targets=targets), out, sort_keys=True)
        sandbox.require_receipt(evidence, head, targets=targets)
        write_local_manifest(evidence, head, tree)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    run(args.source, args.head, args.tree, args.wheelhouse, args.evidence)
    print("Local sandbox receipt created; it is not an authenticated administrative artifact.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
