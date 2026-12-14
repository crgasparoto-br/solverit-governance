"""Single administrative entry point for M4. All live pins ship inactive.

The reviewed runtime can record, reconcile, explicitly integrate, or recover
from an earlier authenticated M2 archive. Scheduled scans never merge. The
current candidate must not receive credentials or operational activation.
"""
from __future__ import annotations

import argparse
import json
import os
import resource
import stat
import subprocess
import tempfile
from pathlib import Path

from .controller import Blocked, GitHub, canonical, load_policy, strict_json
from .decision_ledger import DIGEST, REF, SHA, UNRESOLVED, integration_blocked
from .m2_transport import ADMIN, MAX_ZIP, OPERATOR_ID, ROOT, Context, positive, require
from .m4_backend import load_backend, open_candidate_service
from .m4_integration import REPO, execute_candidate, load_integration, reconcile_sent, rule_digest, rule_material
from .m4_record import record_current, revoke_known
from .m4_reconcile import OPERATION_ERRORS, reconcile_current

RUNTIME_PATH = ROOT / "policy/runtime.json"
PINS = {"admin_repository_id", "product_installation_id", "ledger_protection_ruleset_id",
        "ledger_protection_ruleset_sha256", "ledger_update_ruleset_sha256"}
MODES = ("preflight", "record", "reconcile", "integrate", "recover", "scan")


def load_runtime(path: Path = RUNTIME_PATH):
    policy = strict_json(path.read_bytes(), limit=16384)
    require(set(policy) == PINS | {"schema_version", "enabled"}
            and type(policy["schema_version"]) is int and policy["schema_version"] == 1
            and type(policy["enabled"]) is bool, "invalid runtime policy")
    if not policy["enabled"]:
        require(all(policy[key] is None for key in PINS), "inactive runtime has live pins")
    else:
        for key in PINS:
            if key.endswith("_sha256"):
                require(isinstance(policy[key], str) and DIGEST.fullmatch(policy[key]),
                        "invalid runtime ruleset digest")
            else:
                positive(policy[key])
    return policy


def workflow_context(env):
    sha = env.get("GITHUB_WORKFLOW_SHA")
    require(env.get("GITHUB_REPOSITORY") == ADMIN
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_ACTOR_ID") == str(OPERATOR_ID)
            and env.get("GITHUB_EVENT_NAME") in {"workflow_dispatch", "schedule"}
            and isinstance(sha, str) and SHA.fullmatch(sha)
            and env.get("GITHUB_SHA") == sha, "untrusted runtime context")
    mode = env.get("M4_MODE")
    require(mode in MODES and (env["GITHUB_EVENT_NAME"] != "schedule" or mode == "scan"),
            "scheduled operation may only scan")
    return sha, mode


def activation(runtime, backend, integration, controller, env):
    _, mode = workflow_context(env)
    enabled = [runtime["enabled"], backend["enabled"], integration["enabled"], controller["enabled"]]
    switches = (env.get("M4_RUNTIME_ENABLED"), env.get("AUTHORITY_ENABLED"))
    if not any(enabled) and all(value in {None, "", "false"} for value in switches):
        return False
    require(all(enabled) and switches == ("true", "true")
            and env.get("APP_ID") == str(integration["approval_app_id"]) == str(controller["app_id"])
            and env.get("LEDGER_APP_ID") == str(backend["writer_app_id"])
            and runtime["ledger_protection_ruleset_id"] != backend["writer_ruleset_id"],
            "runtime activation pins or external switches differ")
    return mode != "preflight"


def installation_scope(token, repository, repository_id):
    """Read back token repository scope; App/installation provenance also comes
    from the pinned minting action and its installation-id output."""
    require(isinstance(token, str) and bool(token), "installation token missing")
    response = subprocess.run(
        ["gh", "api", "--method", "GET", "/installation/repositories?per_page=100"],
        capture_output=True, timeout=30, check=False,
        env={**os.environ, "GH_TOKEN": token},
    )
    require(response.returncode == 0 and len(response.stdout) <= 1024 * 1024,
            "installation scope readback unavailable")
    value = strict_json(response.stdout)
    rows = value.get("repositories")
    require(value.get("total_count") == 1 and type(rows) is list and len(rows) == 1
            and rows[0].get("full_name") == repository and rows[0].get("id") == repository_id,
            "installation token scope differs")


def verify_ledger_layers(api, runtime, backend):
    prefix = "/repos/" + ADMIN
    repo = api.request(prefix)
    require(repo.get("id") == runtime["admin_repository_id"] and repo.get("full_name") == ADMIN,
            "ledger repository identity differs")
    branch = "refs/heads/" + REF
    specs = (
        (runtime["ledger_protection_ruleset_id"], runtime["ledger_protection_ruleset_sha256"],
         [], {"deletion", "non_fast_forward"}),
        (backend["writer_ruleset_id"], runtime["ledger_update_ruleset_sha256"],
         [{"actor_id": backend["writer_app_id"], "actor_type": "Integration", "bypass_mode": "always"}],
         {"update"}),
    )
    effective_expected = []
    for number, digest, actors, types in specs:
        row = rule_material(api.request(f"{prefix}/rulesets/{number}"))
        require(row["id"] == number and row["source"] == ADMIN
                and row["source_type"] == "Repository" and row["target"] == "branch"
                and row["enforcement"] == "active"
                and row["conditions"] == {"ref_name": {"include": [branch], "exclude": []}}
                and row["bypass_actors"] == actors and rule_digest(row) == digest
                and type(row["rules"]) is list and len(row["rules"]) == len(types)
                and {rule["type"] for rule in row["rules"]} == types,
                "ledger protection pin or exclusive writer differs")
        for rule in row["rules"]:
            require(rule.get("parameters", {}) in ({}, {"update_allows_fetch_and_merge": False}),
                    "unexpected ledger rule parameters")
            effective_expected.append({**rule, "ruleset_id": number,
                                       "ruleset_source": ADMIN, "ruleset_source_type": "Repository"})
    effective = api.pages(f"{prefix}/rules/branches/{REF}")
    require(sorted(map(canonical, effective)) == sorted(map(canonical, effective_expected)),
            "effective ledger protection differs")


class ReadRouter:
    def __init__(self, admin, product):
        self.admin, self.product = admin, product

    def request(self, path, *, method="GET", data=None):
        require(method == "GET" and data is None, "read router forbids mutations")
        if path.startswith("/repos/" + ADMIN + "/"):
            return self.admin.request(path)
        require(path == "/repos/" + REPO or path.startswith("/repos/" + REPO + "/"),
                "read router repository differs")
        return self.product.request(path)


class ProductEffect:
    """A token is usable only through the exact check or merge endpoint family."""

    def __init__(self, api, mode):
        require(mode in {"check", "merge"}, "invalid effect role")
        self.api, self.mode = api, mode

    def request(self, path, *, method="GET", data=None):
        import re
        prefix = "/repos/" + REPO
        if self.mode == "check":
            valid = (method == "GET" and data is None and
                     re.fullmatch(re.escape(prefix) + r"/commits/[0-9a-f]{40}/check-runs\?.+", path)
                     or method == "POST" and path == prefix + "/check-runs"
                     or method in {"GET", "PATCH"} and
                     re.fullmatch(re.escape(prefix) + r"/check-runs/[1-9][0-9]*", path))
        else:
            valid = (method == "PUT" and
                     re.fullmatch(re.escape(prefix) + r"/pulls/[1-9][0-9]*/merge", path)
                     and type(data) is dict and data.get("merge_method") == "merge"
                     and isinstance(data.get("sha"), str) and SHA.fullmatch(data["sha"]))
        require(bool(valid), "product effect outside role")
        return self.api.request(path, method=method, data=data)

    def pages(self, path, *, field=None):
        return GitHub.pages(self, path, field=field)


def archive_bytes(admin_token, artifact_id):
    positive(artifact_id)
    # Bound disk writes before download, not just after accepting an archive.
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_ZIP, MAX_ZIP))

    with tempfile.TemporaryDirectory(prefix="m4-archive-") as directory:
        path = Path(directory) / "artifact.zip"
        with path.open("xb") as stream:
            completed = subprocess.run(
                ["gh", "api", "--method", "GET",
                 f"/repos/{ADMIN}/actions/artifacts/{artifact_id}/zip"],
                stdout=stream, stderr=subprocess.DEVNULL, timeout=90, check=False,
                preexec_fn=limit, env={**os.environ, "GH_TOKEN": admin_token},
            )
        info = path.lstat()
        require(completed.returncode == 0 and stat.S_ISREG(info.st_mode)
                and 0 < info.st_size <= MAX_ZIP, "exact archive download failed")
        return path.read_bytes()


def prior_delivery(decision, current_sha, pull):
    require(isinstance(decision, dict) and decision.get("admin_sha") == current_sha,
            "prior decision is not from the current administrative revision")
    return Context(current_sha, positive(decision.get("evidence_run")),
                   positive(decision.get("evidence_attempt")), pull), positive(decision.get("artifact_id"))


def reconcile_one(product, ledger, current_sha, pull, archive_loader):
    _head, states, _ops = ledger.read()
    state = states.get(pull, {})
    if (state.get("integration") or {}).get("state") in UNRESOLVED | {"merge_confirmed"}:
        return reconcile_sent(product, ledger, pull)
    if state.get("status") != "decided":
        return {"state": "NO_CURRENT_DECISION", "pull_request": pull}
    try:
        context, artifact_id = prior_delivery(state["decision"], current_sha, pull)
    except OPERATION_ERRORS:
        revoke_known(ledger, pull, state["watermark"])
        return {"state": "STALE_ADMINISTRATIVE_REVISION_REVOKED", "pull_request": pull}
    try:
        raw = archive_loader(artifact_id)
    except OPERATION_ERRORS:
        raw = None
    return reconcile_current(product, ledger, context, artifact_id, raw)


def dispatch(product, rules_api, checks, merger, ledger, integration, current_sha, mode,
             pull, run, attempt, artifact, comment, archive_loader, maximum=20):
    """Shared runtime path exercised by integration tests; no caller receipt accepted."""
    require(mode in {"record", "reconcile", "integrate", "recover", "scan"}, "unsupported runtime operation")
    if mode == "scan":
        require(pull == run == attempt == artifact == comment == 0, "scan does not accept a delivery")
        _, states, _ = ledger.read()
        # Include a mandatory later observation of confirmed integrations.
        # Completed follow-ups/invalidation markers are historical, not an
        # ever-growing active backlog. Explicit recovery can inspect them again.
        pending = []
        for number, state in sorted(states.items()):
            integration_state = state.get("integration") or {}
            if (state.get("status") == "decided"
                    or integration_blocked(integration_state)
                    or (integration_state.get("state") == "merge_confirmed"
                        and not integration_state.get("review_followup")
                        and not integration_state.get("invalidation"))):
                pending.append(number)
        require(type(maximum) is int and 1 <= maximum <= 20 and len(pending) <= maximum,
                "scheduled reconciliation inventory exceeds its limit")
        return {"state": "SCAN_OBSERVED", "results": [
            reconcile_one(product, ledger, current_sha, number, archive_loader) for number in pending]}
    positive(pull)
    if mode in {"reconcile", "recover"}:
        require(run == attempt == artifact == comment == 0, "recovery uses the signed prior delivery")
        if mode == "recover":
            return reconcile_sent(product, ledger, pull)
        return reconcile_one(product, ledger, current_sha, pull, archive_loader)
    context = Context(current_sha, positive(run), positive(attempt), pull)
    raw = archive_loader(positive(artifact))
    positive(comment)
    if mode == "record":
        return record_current(product, ledger, context, artifact, raw, comment)
    require(checks is not None and merger is not None, "explicit integration effect tokens required")
    return execute_candidate(product, rules_api, checks, merger, ledger, integration,
                             context, artifact, raw, comment)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("preflight", "run"))
    args = parser.parse_args()
    env = os.environ
    sha, mode = workflow_context(env)
    runtime, backend, integration = load_runtime(), load_backend(), load_integration()
    controller = load_policy(ROOT / "policy/controller.json")
    active = activation(runtime, backend, integration, controller, env)
    if args.phase == "preflight":
        with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write("active=" + ("true" if active else "false") + "\n")
        print(json.dumps({"state": "CONFIGURED_NOT_PROVEN" if active else "INACTIVE"}))
        return 0
    require(active, "runtime is inactive")
    # Credentials are received only after protected workflow preflight and are
    # removed from the child-process environment before any API operation.
    admin_token = env.pop("ADMIN_READ_TOKEN", "")
    product_token = env.pop("PRODUCT_READ_TOKEN", "")
    ledger_token = env.pop("LEDGER_TOKEN", "")
    check_token = env.pop("PRODUCT_CHECK_TOKEN", "")
    merge_token = env.pop("PRODUCT_MERGE_TOKEN", "")
    signing_key = env.pop("LEDGER_SIGNING_KEY", "")
    require(env.get("PRODUCT_INSTALLATION_ID") == str(runtime["product_installation_id"])
            and env.get("LEDGER_INSTALLATION_ID") == str(backend["writer_installation_id"]),
            "minted installation identity differs")
    installation_scope(product_token, REPO, integration["product_repository_id"])
    installation_scope(ledger_token, ADMIN, runtime["admin_repository_id"])
    if mode == "integrate":
        require(env.get("CHECK_INSTALLATION_ID") == env.get("MERGE_INSTALLATION_ID")
                == str(runtime["product_installation_id"]), "effect installation identity differs")
        installation_scope(check_token, REPO, integration["product_repository_id"])
        installation_scope(merge_token, REPO, integration["product_repository_id"])
    else:
        require(not check_token and not merge_token, "non-integration mode received effect tokens")
    require(bool(signing_key) and len(signing_key) <= 16384, "protected signing key is absent")
    ledger_api = GitHub(ledger_token)
    verify_ledger_layers(ledger_api, runtime, backend)
    router = ReadRouter(GitHub(admin_token), GitHub(product_token))
    with tempfile.TemporaryDirectory(prefix="m4-key-") as directory:
        path = Path(directory) / "signing.pem"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(signing_key)
        del signing_key
        product, ledger = open_candidate_service(router, ledger_api, backend, private_key=path)
        result = dispatch(product, product,
                          ProductEffect(GitHub(check_token), "check") if mode == "integrate" else None,
                          ProductEffect(GitHub(merge_token), "merge") if mode == "integrate" else None,
                          ledger, integration, sha, mode,
                          *[int(env.get(name, "0")) for name in
                            ("PULL_NUMBER", "M2_RUN", "M2_ATTEMPT", "ARTIFACT_ID", "REVIEW_COMMENT_ID")],
                          archive_loader=lambda number: archive_bytes(admin_token, number),
                          maximum=controller["reconciliation"]["maximum_open_pull_requests"])
    print(json.dumps(result, sort_keys=True))
    # Ambiguous or invalid results remain blocking; never turn them into success.
    accepted = {"M4_LEDGER_RECORD_NOT_AUTHORIZATION", "CURRENT_OBSERVED", "MERGE_CONFIRMED",
                "NO_CURRENT_DECISION", "NO_UNRESOLVED_ATTEMPT", "REVOKED", "SUPERSEDED",
                "STALE_ADMINISTRATIVE_REVISION_REVOKED"}
    if result.get("state") == "SCAN_OBSERVED":
        return 0 if all(row.get("state") in accepted for row in result["results"]) else 1
    return 0 if result.get("state", result.get("kind")) in accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
