"""Stage immutable M2 wheels without mounting or executing candidate material.

This is a preparation-only checkpoint. It is not approval, evidence collection,
or a claim that the candidate passed.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[1] / "vendor" / "m2"
IMAGE = "docker.io/library/python@sha256:3c3ba8ad4c85eb63b7568f806434f14e33370056985da7fdf2673621cb1d7e93"
LOCKS = {
    "requirements.lock.txt": "f8c7ceac173b8bc19c1b624f06b78629bee8ba68",
    "entregar-issue/requirements-dev.lock.txt": "2813df8758773e882c5c2e9e6849a80af8138d00",
    "auditar-issue/requirements-dev.lock.txt": "f004f2b9ab491a5da1381b5f2852de6ff8337274",
}
SANDBOX_SHA = "c6abef764f9bd06e9fabf5d7b9e0db770858fcf4"
HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})(?![0-9a-f])")


def git_blob_sha(raw: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw,
        usedforsecurity=False,
    ).hexdigest()


def verified_lock_hashes(root: Path = VENDOR) -> set[str]:
    paths = {**LOCKS, "scripts/run_main_evidence_tests.py": SANDBOX_SHA}
    expected: set[str] = set()
    for path, pin in paths.items():
        file = root / path
        if file.is_symlink() or not stat.S_ISREG(file.lstat().st_mode):
            raise ValueError(f"not an ordinary vendored file: {path}")
        raw = file.read_bytes()
        if git_blob_sha(raw) != pin:
            raise ValueError(f"vendored blob mismatch: {path}")
        if path in LOCKS:
            hashes = HASH.findall(raw.decode("utf-8"))
            if not hashes:
                raise ValueError(f"no wheel digests in {path}")
            expected.update(hashes)
    return expected


def verify_wheels(directory: Path, expected: set[str]) -> None:
    observed: set[str] = set()
    for file in directory.iterdir():
        info = file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or file.suffix != ".whl":
            raise ValueError("wheelhouse contains an unexpected entry")
        with file.open("rb") as stream:
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        if value not in expected or value in observed:
            raise ValueError("wheelhouse digest is unlisted or duplicated")
        observed.add(value)
    if observed != expected:
        raise ValueError("wheelhouse is incomplete")


def seal_wheels(directory: Path, expected: set[str]) -> None:
    # The later candidate container runs as UID 65534. Its wheelhouse mount
    # must be readable even though staging ran under the host user's UID.
    verify_wheels(directory, expected)
    for file in directory.iterdir():
        file.chmod(0o444)
    directory.chmod(0o555)


def stage_command(directory: Path, uid: int, gid: int) -> list[str]:
    if uid <= 0:
        raise ValueError("dependency staging must run as a non-root user")
    vendor = VENDOR.resolve()
    output = directory.resolve()
    if any("," in str(path) or "\n" in str(path) for path in (vendor, output)):
        raise ValueError("mount path contains unsupported characters")
    args = [
        "/usr/bin/docker", "run", "--rm", "--pull=never",
        "--platform", "linux/amd64", "--network", "bridge",
        "--read-only", "--user", f"{uid}:{gid}", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "80",
        "--memory", "1g", "--cpus", "1",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777",
        "--env", "HOME=/tmp",
        "--mount", f"type=bind,src={vendor},dst=/locks,readonly",
        "--mount", f"type=bind,src={output},dst=/wheelhouse",
        IMAGE, "python", "-m", "pip", "--isolated", "download",
        "--require-hashes", "--only-binary=:all:", "--no-cache-dir",
        "--index-url", "https://pypi.org/simple", "--dest", "/wheelhouse",
    ]
    for name in LOCKS:
        args.extend(["-r", "/locks/" + name])
    return args


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    args = parser.parse_args()
    expected = verified_lock_hashes()
    directory = args.wheelhouse
    if directory.exists() or directory.is_symlink():
        raise ValueError("wheelhouse must be a new directory")
    command = stage_command(directory, os.geteuid(), os.getegid())
    directory.mkdir(mode=0o700)
    subprocess.run(command, check=True, timeout=600)
    seal_wheels(directory, expected)
    print(f"Verified wheelhouse: {len(expected)} pinned wheel digests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
