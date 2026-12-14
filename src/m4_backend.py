"""Versioned configuration and request limits for the inactive M4 backend.

No credential acquisition, resource provisioning or live writer entry point.
The future protected writer must authenticate the configured installation and
effective ref protection before constructing an enabled runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from .controller import Blocked, GitHub, strict_json
from .decision_ledger import DIGEST, REF, SHA
from .m2_transport import ADMIN, ROOT, admin_policy, require
from .signed_ledger import Ed25519Events, SignedGitDecisionLedger

POLICY_PATH = ROOT / "policy/ledger-backend.json"
PIN_FIELDS = {"genesis", "minimum_head", "public_key_der_hex", "public_key_sha256",
              "writer_app_id", "writer_installation_id", "writer_ruleset_id"}
EXPECTED_FIELDS = PIN_FIELDS | {"schema_version", "enabled", "repository", "ref", "limits"}


def load_backend(path: Path = POLICY_PATH) -> dict[str, Any]:
    config = strict_json(path.read_bytes(), limit=16384)
    require(set(config) == EXPECTED_FIELDS
            and type(config["schema_version"]) is int and config["schema_version"] == 1
            and type(config["enabled"]) is bool and config["repository"] == ADMIN
            and config["ref"] == "refs/heads/" + REF, "invalid ledger backend policy")
    limits = config["limits"]
    require(type(limits) is dict and set(limits) == {"product_requests", "ledger_requests", "seconds"},
            "invalid reconciliation limits")
    for key, maximum in (("product_requests", 1500), ("ledger_requests", 1500), ("seconds", 600)):
        require(type(limits[key]) is int and 1 <= limits[key] <= maximum, "invalid reconciliation limit")
    if not config["enabled"]:
        require(all(config[key] is None for key in PIN_FIELDS), "inactive backend cannot contain live pins")
        return config
    for field in ("genesis", "minimum_head"):
        require(isinstance(config[field], str) and SHA.fullmatch(config[field]), "invalid ledger history pin")
    for field in ("writer_app_id", "writer_installation_id", "writer_ruleset_id"):
        require(type(config[field]) is int and config[field] > 0, "invalid writer identity pin")
    key = config["public_key_der_hex"]
    pin = config["public_key_sha256"]
    require(isinstance(key, str) and re.fullmatch(r"[0-9a-f]{88}", key)
            and isinstance(pin, str) and DIGEST.fullmatch(pin), "invalid public key pin")
    Ed25519Events(bytes.fromhex(key), pin)
    return config


class RequestBudget:
    """Limits count actual REST requests, including each page, not high-level calls."""

    def __init__(self, maximum: int, deadline: float):
        require(type(maximum) is int and maximum > 0, "invalid request budget")
        self.remaining = maximum
        self.deadline = deadline

    def consume(self):
        if self.remaining <= 0 or time.monotonic() >= self.deadline:
            raise Blocked("reconciliation API budget exhausted")
        self.remaining -= 1

    def check_time(self):
        if time.monotonic() >= self.deadline:
            raise Blocked("reconciliation time budget exhausted")


class BoundedApi:
    """Separate read access to evidence/product and restricted ledger writes."""

    def __init__(self, api, budget: RequestBudget, *, repository: str, ledger: bool = False,
                 allow_write: bool = False):
        require(not allow_write or ledger, "product write is not allowed")
        self.api, self.budget = api, budget
        self.repository, self.ledger, self.allow_write = repository, ledger, allow_write

    def request(self, path, *, method="GET", data=None):
        prefix = "/repos/" + ADMIN
        bare = path.split("?", 1)[0]
        if self.ledger:
            reads = (bare == f"{prefix}/git/ref/heads/{REF}"
                     or re.fullmatch(re.escape(prefix) + r"/git/(commits|trees|blobs)/[0-9a-f]{40}", bare))
            posts = bare in {prefix + "/git/" + kind for kind in ("blobs", "trees", "commits")}
            patch = bare == f"{prefix}/git/refs/heads/{REF}"
            valid = (method == "GET" and bool(reads) and data is None and "?" not in path
                     or self.allow_write and "?" not in path
                     and (method == "POST" and posts
                          or method == "PATCH" and patch and type(data) is dict
                          and set(data) == {"sha", "force"} and data["force"] is False))
        else:
            product = "/repos/" + self.repository
            valid = (method == "GET" and data is None and
                     (bare == product or bare.startswith(product + "/") or bare.startswith(prefix + "/")))
        require(bool(valid) and ".." not in bare.split("/"), "request outside reconciliation boundary")
        self.budget.consume()
        result = self.api.request(path, method=method, data=data)
        self.budget.check_time()
        return result

    def pages(self, path, *, field=None):
        return GitHub.pages(self, path, field=field)


def open_reader(api, config, *, deadline: float) -> SignedGitDecisionLedger:
    require(config["enabled"] is True, "ledger backend is inactive")
    keys = Ed25519Events(bytes.fromhex(config["public_key_der_hex"]), config["public_key_sha256"])
    bounded = BoundedApi(api, RequestBudget(config["limits"]["ledger_requests"], deadline),
                         repository=ADMIN, ledger=True)
    return SignedGitDecisionLedger(bounded, genesis=config["genesis"],
                                   minimum_head=config["minimum_head"], keys=keys)


def open_candidate_service(product_api, ledger_api, config, *, private_key: Path):
    """Factory for an already authenticated writer boundary, not a deployment gate.

    Tests supply REST fixtures and disposable keys. A live workflow MUST first
    authenticate its installation, current effective rules and signing custody;
    this factory does not prove any of those operational prerequisites.
    """
    require(config["enabled"] is True, "ledger backend is inactive")
    policy, _ = admin_policy()
    limits = config["limits"]
    deadline = time.monotonic() + limits["seconds"]
    reader = BoundedApi(product_api, RequestBudget(limits["product_requests"], deadline),
                        repository=policy["repository"])
    writer = BoundedApi(ledger_api, RequestBudget(limits["ledger_requests"], deadline),
                        repository=ADMIN, ledger=True, allow_write=True)
    keys = Ed25519Events(bytes.fromhex(config["public_key_der_hex"]),
                         config["public_key_sha256"], private_key)
    ledger = SignedGitDecisionLedger(writer, genesis=config["genesis"],
                                     minimum_head=config["minimum_head"], keys=keys)
    return reader, ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", required=True)
    parser.parse_args()
    config = load_backend()
    if config["enabled"]:
        raise Blocked("live writer enforcement has not been installed or verified")
    print(json.dumps({"state": "INACTIVE", "repository": ADMIN, "ref": config["ref"],
                      "policy_sha256": hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest(),
                      "writer_enabled": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
