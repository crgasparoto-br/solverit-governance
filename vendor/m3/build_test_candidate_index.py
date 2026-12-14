#!/usr/bin/env python3
"""Derive factual test-case candidates from JUnit without asserting requirement coverage."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

HEX_SHA = re.compile(r"[0-9a-f]{40}\Z")
NO_PYTEST = b'<testsuites name="solverit-no-pytest-lane"/>\n'


def collect(junit: Path, head_sha: str) -> dict:
    if not HEX_SHA.fullmatch(head_sha):
        raise ValueError("exact 40-character material SHA is required")
    if not junit.is_file() or junit.is_symlink() or not junit.stat().st_size:
        raise ValueError("nonempty, regular JUnit source is required")
    raw = junit.read_bytes()
    xml = ET.fromstring(raw)
    if xml.tag not in {"testsuite", "testsuites"}:
        raise ValueError("JUnit root must be testsuite or testsuites")
    tests = []
    ids = set()
    for case in xml.iter("testcase"):
        name = case.get("name") or ""
        suite = case.get("classname") or ""
        if not name.strip() or not suite.strip():
            raise ValueError("JUnit testcase must carry name and classname")
        identity = f"{suite}::{name}"
        if identity in ids:
            raise ValueError("duplicate testcase identity; cannot prove unique control")
        ids.add(identity)
        statuses = [s.tag for s in case if s.tag in {"failure", "error", "skipped"}]
        status = statuses[0] if statuses else "passed"
        tests.append({"id": identity, "status": status})
    if not tests:
        raise ValueError("empty JUnit report cannot prove a test run")
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("JUnit input exceeds bounded index size")
    return {
        "schema_version": 1, "subject_sha": head_sha,
        "source": {"name": junit.name, "sha256": hashlib.sha256(raw).hexdigest()},
        "tests": sorted(tests, key=lambda x: x["id"]),
        "counts": {status: sum(item["status"] == status for item in tests)
                   for status in ("passed", "failure", "error", "skipped")},
        "requirement_mapping": "UNKNOWN",
        "certification": "NOT_ASSERTED",
    }



def collect_with_runner_execution(junit: Path, head_sha: str, *, root: Path,
                                  authenticated_runner_context: dict, verify_source=None) -> dict:
    """Extend the existing index with original, authenticated runner cases.

    The legacy JUnit input must be the original pytest report, not a merged
    report containing rewritten Node/Vitest names. The caller authenticates
    that collection contract independently of the material PR.
    """
    from runner_grounding_execution import load_runner_execution

    index = collect_original_pytest_lane(
        root, junit, head_sha, authenticated_runner_context, verify_source=verify_source)
    inventory, _ = load_runner_execution(
        root, junit.parent, head_sha, authenticated_runner_context, verify_source=verify_source)
    return extend_runner_index(index, inventory, authenticated_runner_context)



def collect_original_pytest_lane(root: Path, junit: Path, head: str, context: dict, *, verify_source=None) -> dict:
    if context.get("pytest_lane", "required") == "required":
        index = collect(junit, head)
        validate_original_pytest_lane(root, junit, head, index, verify_source=verify_source)
        return index
    if (context.get("pytest_lane") != "none" or not HEX_SHA.fullmatch(head)
            or not junit.is_file() or junit.is_symlink() or junit.read_bytes() != NO_PYTEST):
        raise ValueError("native-only execution requires explicit protected absence of pytest lane")
    return {
        "schema_version": 1, "subject_sha": head,
        "source": {"name": junit.name, "sha256": hashlib.sha256(NO_PYTEST).hexdigest()},
        "tests": [], "counts": dict.fromkeys(("passed", "failure", "error", "skipped"), 0),
        "requirement_mapping": "UNKNOWN", "certification": "NOT_ASSERTED",
    }


def validate_original_pytest_lane(root: Path, junit: Path, head_sha: str, index: dict, *, verify_source=None) -> None:
    """Exclude normalized JS aliases from the legacy lane of a mixed index."""
    import subprocess

    from bind_grounding_execution import RESULT_LINE, junit_identity

    log = junit.parent / "pytest-exact-head.log"
    if log.is_symlink() or not log.is_file() or not 0 < log.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError("mixed index requires original pytest execution log")
    observed, checked = set(), set()
    for line in log.read_text(encoding="utf-8").splitlines():
        match = RESULT_LINE.fullmatch(line)
        if not match or match["status"] != "PASSED":
            continue
        path, identity = junit_identity(match["case"])
        if identity in observed:
            raise ValueError("duplicate passed pytest identity in mixed runner execution")
        observed.add(identity)
        if path in checked:
            continue
        if verify_source is not None:
            verify_source(head_sha, path)
            checked.add(path)
            continue
        result = subprocess.run(
            ["git", "--literal-pathspecs", "ls-tree", "-z", "--full-tree", head_sha, "--", path],
            cwd=root, capture_output=True, check=True).stdout
        expected = rb"100(?:644|755) blob [0-9a-f]{40}\t" + re.escape(path.encode()) + rb"\x00"
        if not re.fullmatch(expected, result):
            raise ValueError("pytest lane refers to a nonmaterial test file")
        checked.add(path)
    if observed != {row["id"] for row in index["tests"] if row["status"] == "passed"}:
        raise ValueError("mixed index requires original pytest JUnit, not rewritten runner aliases")


def extend_runner_index(index: dict, inventory: dict, authenticated_runner_context: dict) -> dict:
    """Build the single factual candidate index from already revalidated sources."""
    existing = {row["id"] for row in index["tests"]}
    if existing & set(inventory):
        raise ValueError("legacy JUnit overlaps authenticated original runner identities")
    for row in index["tests"]:
        row["binding_eligible"] = row["status"] == "passed"
    index["tests"] = sorted([*index["tests"], *inventory.values()], key=lambda row: row["id"])
    index["schema_version"] = 2
    index["runner_execution"] = {
        "identity": authenticated_runner_context["identity"],
        "receipt_sha256": authenticated_runner_context["receipt_sha256"],
    }
    index["counts"] = {status: sum(row["status"] == status for row in index["tests"])
                       for status in ("passed", "failure", "error", "skipped")}
    return index


def passed_case_ids(index: dict) -> set[str]:
    """Return only unique, passed cases eligible for factual control binding."""
    version = index.get("schema_version")
    if type(version) is not int or version not in {1, 2}:
        raise ValueError("unsupported test candidate index version")
    result, seen = set(), set()
    for row in index["tests"]:
        identity = row["id"]
        if identity in seen:
            raise ValueError("duplicate candidate identity")
        seen.add(identity)
        if version == 2 and type(row.get("binding_eligible")) is not bool:
            raise ValueError("runner candidate lacks an explicit eligibility decision")
        if row["status"] == "passed" and (version == 1 or row["binding_eligible"]):
            result.add(identity)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        directory = args.junit.parent
        receipt = directory / "runner-execution-receipt.json"
        if receipt.exists() or receipt.is_symlink():
            from collect_runner_grounding_execution import actions_runner_context

            root = Path.cwd()
            context = actions_runner_context(root, directory, Path(os.environ["GITHUB_EVENT_PATH"]),
                                             args.head_sha)
            if context is None:
                raise ValueError("missing protected native runner context")
            output = collect_with_runner_execution(args.junit, args.head_sha, root=root,
                                                   authenticated_runner_context=context)
        else:
            output = collect(args.junit, args.head_sha)
    except (ValueError, ET.ParseError, OSError, KeyError) as error:
        print(f"BLOCK: no trustworthy JUnit candidate index: {error}")
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Recorded {len(output['tests'])} exact-SHA test candidates; semantic mapping UNKNOWN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
