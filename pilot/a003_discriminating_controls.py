"""A-003 diagnostic only: execute unchanged tests against exact material and two local mutants."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ADMIN = "9862d2509cdb3496882b80c4578a1b1b1782f9cb"
HEAD = "c6c8e63b0df72c94d2a070d05c297ede7ec0c7e3"
TREE = "7f5c740584ac8996b0ab549fa866a510c03f330d"
CODE = "scripts/run_main_evidence_tests.py"
TEST = "tests/test_main_evidence_isolation.py"
CODE_BLOB = "b9166be6c757079ea575362c056be009c5f949f4"
TEST_BLOB = "f832ade509dfa24df54792493fb5d49aceaa9793"
CLASS = "tests.test_main_evidence_isolation"
SYMLINK = "test_authenticated_baseline_lane_uses_only_exact_git_inventory[symlink]"
SKIPPED = "test_recorded_baseline_lane_requires_its_named_passing_suite[tests.test_verify_local_baseline-skipped-False]"
CASES = (
    "test_authenticated_baseline_lane_uses_only_exact_git_inventory[present]",
    SYMLINK,
    "test_recorded_baseline_lane_requires_its_named_passing_suite[tests.test_verify_local_baseline-passed-True]",
    SKIPPED,
    "test_recorded_baseline_lane_requires_its_named_passing_suite[tests.test_verify_local_baseline_lookalike-passed-False]",
    "test_authenticated_main_m1_lane_uses_only_complete_exact_git_inventory[both]",
)
MUTANTS = (
    ("exact", None, None, None),
    ("accept-symlink",
     b'types=(("blob", "100644"), ("blob", "100755"))) is not None',
     b'types=(("blob", "100644"), ("blob", "100755"), ("blob", "120000"))) is not None',
     SYMLINK),
    ("accept-skipped",
     b' and item.get("status") == "passed":',
     b':', SKIPPED),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    raw = path.read_bytes()
    return {"sha256": digest(raw), "bytes": len(raw)}


def verify_results(xml, expected_failure):
    root = ET.parse(xml).getroot()
    cases = root.findall(".//testcase")
    require(len(cases) == len(CASES), "unexpected number of JUnit cases")
    require({(case.get("classname"), case.get("name")) for case in cases}
            == {(CLASS, name) for name in CASES}, "JUnit case identity differs")
    failed = []
    for case in cases:
        require(case.find("error") is None and case.find("skipped") is None,
                "error or skip is not a discriminatory failure")
        failures = case.findall("failure")
        require(len(failures) <= 1, "unexpected duplicate failure")
        if failures:
            failed.append(case.get("name"))
            require("DID NOT RAISE" in (failures[0].get("message", "") + (failures[0].text or "")),
                    "failure did not arise from missing semantic rejection")
    require(failed == ([] if expected_failure is None else [expected_failure]),
            "wrong discriminatory result")
    return {"passed": len(cases) - len(failed), "failed": failed, "errors": 0, "skipped": 0}


def run_variant(name, old, new, expected, source, wheels, output, staging, sandbox):
    from src.m2_sandbox import stage_material, result_mount, git, git_env
    from src.m2_wheelhouse import VENDOR, git_blob_sha
    with tempfile.TemporaryDirectory(prefix="a003-", dir=staging) as temporary:
        root = Path(temporary)
        material = root / "material"
        stage_material(source, material, HEAD, TREE)
        code = material / CODE
        original = code.read_bytes()
        require(git_blob_sha(original) == CODE_BLOB and
                git_blob_sha((material / TEST).read_bytes()) == TEST_BLOB,
                "material blobs differ")
        if old is not None:
            require(original.count(old) == 1, "mutation anchor is not unique")
            code.write_bytes(original.replace(old, new, 1))
        expected_status = "" if old is None else "M " + CODE
        require(git(["-C", str(material), "status", "--porcelain", "--untracked-files=all"], root)
                == expected_status, "unexpected material mutation")
        require(git_blob_sha((material / TEST).read_bytes()) == TEST_BLOB,
                "tests changed during mutation")
        patch = subprocess.check_output(
            ["/usr/bin/git", "-C", str(material), "diff", "--no-ext-diff", "--binary", HEAD, "--", CODE],
            env=git_env(root), timeout=30)
        require(len(patch) <= 8192 and bool(patch) == (old is not None), "unexpected patch")
        folder = output / name
        folder.mkdir()
        (folder / "controlled.diff").write_bytes(patch)
        command = ["python", "-m", "pytest", "-vv", "--tb=short",
                   "--basetemp=/work/pytest", "--junitxml=/result/pytest-exact-head.xml",
                   *[TEST + "::" + case for case in CASES]]
        result = root / "result"
        result.mkdir()
        with result_mount(sandbox, result):
            args = sandbox.docker_args(material, VENDOR, wheels, result, HEAD,
                                       targets=sandbox.EXTENDED_TEST_TARGETS)
            # Only replace the final test invocation, never the isolation options,
            # containment probe, dependency setup or pinned runtime.
            args[-1] = sandbox.CONTAINER_SETUP + "exec " + shlex.join(command)
            container = subprocess.check_output(args, text=True, timeout=30).strip()
            require(len(container) == 64 and all(c in "0123456789abcdef" for c in container),
                    "invalid container ID")
            try:
                cli_code = sandbox.capture(container, folder / "raw.log")
                state = json.loads(sandbox.docker("inspect", "--format", "{{json .State}}", container))
            finally:
                sandbox.docker("rm", "-f", container)
            sandbox.export_xml(result / sandbox.XML, folder / "junit.xml")
        expected_code = 0 if expected is None else 1
        state_summary = {key: state.get(key) for key in ("Status", "ExitCode", "OOMKilled", "Error")}
        row = {
            "variant": name, "base_head": HEAD, "base_tree": TREE, "source_path": CODE,
            "original_blob": CODE_BLOB, "executed_blob": git_blob_sha(code.read_bytes()),
            "original_sha256": digest(original), "executed_sha256": digest(code.read_bytes()),
            "unchanged_test_blob": TEST_BLOB, "command": command,
            "expected_failure": expected, "expected_exit": expected_code,
            "cli_exit": cli_code, "container_state": state_summary,
            "files": {key: identity(folder / key) for key in ("controlled.diff", "raw.log", "junit.xml")},
        }
        (folder / "result.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
        require(type(cli_code) is int and cli_code == expected_code and
                state_summary == {"Status": "exited", "ExitCode": expected_code,
                                  "OOMKilled": False, "Error": ""},
                "unexpected container/pytest exit; not a discriminatory result")
        row["junit"] = verify_results(folder / "junit.xml", expected)
        (folder / "result.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"variant": name, "exit": cli_code, **row["junit"]}, sort_keys=True))
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("trusted", "source", "wheels", "output"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    trusted, source, wheels, output = (getattr(args, x).resolve() for x in
                                       ("trusted", "source", "wheels", "output"))
    require(os.environ.get("GITHUB_REPOSITORY") == "crgasparoto-br/solverit-governance"
            and os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
            and os.environ.get("GITHUB_BASE_REF") == "main"
            and os.environ.get("GITHUB_HEAD_REF") == "pilot/a003-pr22-discriminating-controls",
            "not the diagnostic PR workflow")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    pr = event["pull_request"]
    require(pr["base"]["sha"] == ADMIN and pr["head"]["repo"]["full_name"] ==
            "crgasparoto-br/solverit-governance", "diagnostic identity differs")
    sys.path.insert(0, str(trusted))
    from src.m2_sandbox import git, load_sandbox
    from src.m2_wheelhouse import verify_wheels, verified_lock_hashes, IMAGE
    require(git(["-C", str(trusted), "rev-parse", "HEAD"], trusted) == ADMIN,
            "trusted administrative checkout differs")
    require(git(["-C", str(source), "rev-parse", "HEAD"], trusted) == HEAD and
            git(["-C", str(source), "rev-parse", "HEAD^{tree}"], trusted) == TREE,
            "product checkout differs")
    pilot = Path(__file__).resolve().parent.parent
    require(git(["-C", str(pilot), "rev-parse", "HEAD"], trusted) == pr["head"]["sha"],
            "diagnostic checkout differs")
    verify_wheels(wheels, verified_lock_hashes())
    sandbox = load_sandbox()
    output.mkdir(mode=0o700)
    rows = [run_variant(*variant, source, wheels, output, output.parent, sandbox)
            for variant in MUTANTS]
    manifest = {
        "kind": "A003_DIAGNOSTIC_NOT_AUTHORIZATION", "admin_sha": ADMIN,
        "product_head": HEAD, "product_tree": TREE, "diagnostic_head": pr["head"]["sha"],
        "diagnostic_pr": pr["number"], "workflow_sha": os.environ["GITHUB_WORKFLOW_SHA"],
        "workflow_ref": os.environ["GITHUB_WORKFLOW_REF"],
        "repository": os.environ["GITHUB_REPOSITORY"], "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]), "job": os.environ["GITHUB_JOB"],
        "actor_id": os.environ["GITHUB_ACTOR_ID"], "image": IMAGE,
        "variants": rows, "scope": "actual tests with simulated Git inventories; no live approval or merge",
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print("A003_DIAGNOSTIC_NOT_AUTHORIZATION: exact=6/6, two variants each rejected for expected reason.")


if __name__ == "__main__":
    main()
