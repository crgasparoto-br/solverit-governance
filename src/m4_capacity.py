"""Admission and recovery headroom for the bounded, inactive M4 service.

A capacity forecast is not evidence, approval, or a guarantee of REST latency.
All material, review, rule, ledger and check validators still run normally.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager

from .m2_transport import ADMIN, require
from .m3_review import (PREFIX, MAX_PROVENANCE_CHANGED_FILES, MAX_PROVENANCE_COMMITS,
                        load_pinned, operator_policy, recovered_review)
from .m4_backend import BoundedApi, CapacityBlocked

# Part of the existing total budgets, not additional quota.
PRODUCT_RECOVERY = 64
LEDGER_RECOVERY = 120
RECOVERY_SECONDS = 45
PRODUCT_MARGIN = 32
LEDGER_NORMAL = {"record": 96, "reconcile": 80, "integrate": 180}
NORMAL_SECONDS = {"record": 30, "reconcile": 30, "integrate": 60}
REPETITIONS = {"record": 3, "reconcile": 2, "integrate": 5}


def _budgets(api, ledger):
    return [boundary.budget for boundary in (api, getattr(ledger, "api", None))
            if isinstance(boundary, BoundedApi)]


@contextmanager
def recovery_capacity(api, ledger):
    """Use reserved headroom only for compensation or readback, never new sends."""
    with ExitStack() as stack:
        for budget in _budgets(api, ledger):
            stack.enter_context(budget.recovery())
        yield


def require_send_capacity(api, ledger):
    for budget in _budgets(api, ledger):
        budget.require_capacity(1)


def _pages(api, path, *, field=None):
    before = api.budget.remaining
    rows = api.pages(path, field=field)
    return rows, before - api.budget.remaining


def _probe_review(api, context, comment_id):
    prefix = "/repos/" + api.repository
    rows, pages = _pages(api, f"{prefix}/issues/{context.pull_number}/comments")
    validator = load_pinned("session_review.py")
    policy, _ = operator_policy()
    candidates = [row for row in rows if validator.allowed(row, policy)
                  and isinstance(row.get("body"), str)
                  and row["body"].startswith((PREFIX, validator.PREFIX))]
    if (not candidates or not all(type(row.get("id")) is int and row["id"] > 0 for row in candidates)
            or len({row["id"] for row in candidates}) != len(candidates)):
        return False, pages
    selected = max(candidates, key=lambda row: row["id"])
    if comment_id is not None and selected["id"] != comment_id:
        return False, pages
    if not selected["body"].startswith(PREFIX):
        return False, pages
    try:
        return recovered_review(selected, validator), pages
    except ValueError:
        # Invalid or missing reviews remain the responsibility of normal
        # observation/revocation. This probe cannot authorize a review.
        return False, pages


def _admission(api, ledger, context, mode, comments):
    prefix = "/repos/" + api.repository
    pr = api.request(f"{prefix}/pulls/{context.pull_number}")
    commits, changed = pr.get("commits"), pr.get("changed_files")
    if (type(commits) is not int or not 1 <= commits <= MAX_PROVENANCE_COMMITS
            or type(changed) is not int or not 1 <= changed <= MAX_PROVENANCE_CHANGED_FILES
            or (changed == MAX_PROVENANCE_CHANGED_FILES and commits != 1)):
        raise CapacityBlocked("recovered delivery outside supported material capacity")
    # Cold replay authenticates the entire history and charges the actual
    # requests before admission. Subsequent reads must extend this prefix.
    _head, _states, operations = ledger.read()
    admin = f"/repos/{ADMIN}/actions/runs/{context.run_id}"
    _, jobs = _pages(api, f"{admin}/attempts/{context.attempt}/jobs", field="jobs")
    _, artifacts = _pages(api, f"{admin}/artifacts", field="artifacts")
    checks = 0
    if mode == "integrate":
        head = (pr.get("head") or {}).get("sha")
        from .m2_transport import SHA
        require(isinstance(head, str) and SHA.fullmatch(head), "invalid capacity probe HEAD")
        _, checks = _pages(api, f"{prefix}/commits/{head}/check-runs?filter=latest", field="check_runs")

    # After immutable tree/blob reuse, collect_input: three target walks
    # (6 fresh REST reads each), lane commit, two completed_m2 calls
    # (6 single reads + 2 job inventories + 1 artifact inventory each).
    collect = 31 + 4 * jobs + 2 * artifacts
    # Two live comment inventories and two independent provenance walks.
    verify = 2 * comments + 2 * commits + 14
    # Additional target reads, rules/check/base/readback paths, cold object
    # reads and a separate drift margin. Count the measured page sizes,
    # never assume all inventories fit on page one.
    overhead = 60 + 5 * comments + 4 * checks + 18 if mode == "integrate" else 10 + comments
    needed = REPETITIONS[mode] * (collect + verify) + overhead + 24 + PRODUCT_MARGIN
    api.budget.require_capacity(needed, NORMAL_SECONDS[mode])
    ledger.api.budget.require_capacity(LEDGER_NORMAL[mode], NORMAL_SECONDS[mode])
    return {"product_forecast": needed, "history_events": len(operations),
            "comment_pages": comments, "job_pages": jobs,
            "artifact_pages": artifacts, "check_pages": checks}


@contextmanager
def delivery_capacity(api, ledger, context, artifact_id, raw, mode, comment_id=None):
    """Refuse an unadmittable recovered delivery before durable review effects.

    Nested reconciliation inside integration shares the same budgets/admission.
    The normal validators re-observe every mutable endpoint, so later growth or
    outages can still block. The held-back capacity is usable for compensation.
    """
    if (not isinstance(api, BoundedApi) or not isinstance(getattr(ledger, "api", None), BoundedApi)
            or api.capacity_depth or not isinstance(raw, bytes) or artifact_id is None):
        yield
        return
    api.capacity_depth += 1
    try:
        recovered, comments = _probe_review(api, context, comment_id)
        if not recovered:
            yield
            return
        require(api.cache_immutable, "recovered M4 requires bounded immutable-object reuse")
        with ExitStack() as stack:
            stack.enter_context(api.budget.holdback(max(PRODUCT_RECOVERY, 4 * comments + 20),
                                                   RECOVERY_SECONDS))
            stack.enter_context(ledger.api.budget.holdback(LEDGER_RECOVERY, RECOVERY_SECONDS))
            _admission(api, ledger, context, mode, comments)
            api.recovered_admitted = True
            yield
    finally:
        api.recovered_admitted = False
        api.capacity_depth -= 1
