"""Versioned configuration and request limits for the inactive M4 backend.

No credential acquisition, resource provisioning or live writer entry point.
The future protected writer must authenticate the configured installation and
effective ref protection before constructing an enabled runtime.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .controller import Blocked, GitHub, canonical, strict_json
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


class CapacityBlocked(Blocked):
    """A capacity refusal is not evidence that a review is invalid."""


class RequestBudget:
    """Limits count actual REST requests, including each page, not high-level calls."""

    def __init__(self, maximum: int, deadline: float):
        require(type(maximum) is int and maximum > 0, "invalid request budget")
        self.remaining = maximum
        self.deadline = deadline
        self.reserve_requests = 0
        self.reserve_seconds = 0
        self._recovering = 0

    def require_capacity(self, requests=0, seconds=0):
        floor = 0 if self._recovering else self.reserve_requests
        time_floor = 0 if self._recovering else self.reserve_seconds
        if self.remaining - floor < requests:
            raise CapacityBlocked("reconciliation API budget insufficient")
        if time.monotonic() + seconds >= self.deadline - time_floor:
            raise CapacityBlocked("reconciliation time budget insufficient")

    def consume(self):
        self.require_capacity(1)
        self.remaining -= 1

    def check_time(self):
        time_floor = 0 if self._recovering else self.reserve_seconds
        if time.monotonic() >= self.deadline - time_floor:
            raise CapacityBlocked("reconciliation time budget exhausted")

    @contextmanager
    def holdback(self, requests, seconds):
        prior = self.reserve_requests, self.reserve_seconds
        self.reserve_requests = max(requests, self.reserve_requests)
        self.reserve_seconds = max(seconds, self.reserve_seconds)
        try:
            yield
        finally:
            self.reserve_requests, self.reserve_seconds = prior

    @contextmanager
    def recovery(self):
        # No replenishment or extension of the original absolute limits.
        self._recovering += 1
        try:
            yield
        finally:
            self._recovering -= 1


class BoundedApi:
    """Separate read access to evidence/product and restricted ledger writes."""

    # Bounded process-local immutable Git objects. Four tree responses
    # of up to 32 MiB plus 32 MiB decoded source (base64 expansion) fit.
    MAX_CACHE_BYTES = 192 * 1024 * 1024

    def __init__(self, api, budget: RequestBudget, *, repository: str, ledger: bool = False,
                 allow_write: bool = False, cache_immutable: bool = False):
        require(not allow_write or ledger, "product write is not allowed")
        require(not cache_immutable or not ledger, "ledger uses signed replay, not product cache")
        self.api, self.budget = api, budget
        self.repository, self.ledger, self.allow_write = repository, ledger, allow_write
        self.cache_immutable = cache_immutable
        self._immutable = {}
        self._cache_bytes = 0
        self.capacity_depth = 0
        self.recovered_admitted = False

    def immutable_key(self, path):
        if not self.cache_immutable:
            return None
        prefix = "/repos/" + self.repository
        match = re.fullmatch(re.escape(prefix) + r"/git/(trees|blobs)/([0-9a-f]{40})(\?recursive=1)?", path)
        if match is None or (match[1] == "blobs" and match[3] is not None):
            return None
        return match

    def remember_immutable(self, path, match, value):
        # Consumers still validate the complete object on every use.
        # Never cache refs, commits, PR/issue/comment/run/check inventories.
        if type(value) is not dict or value.get("sha") != match[2]:
            return
        if match[1] == "trees":
            if value.get("truncated") is not False or type(value.get("tree")) is not list:
                return
        else:
            try:
                if value.get("encoding") != "base64" or type(value.get("size")) is not int:
                    return
                raw = base64.b64decode(value["content"].replace("\n", ""), validate=True)
                if len(raw) != value["size"] or hashlib.sha1(
                        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() != match[2]:
                    return
            except (KeyError, AttributeError, ValueError, TypeError, binascii.Error):
                return
        encoded = canonical(value)
        if self._cache_bytes + len(encoded) <= self.MAX_CACHE_BYTES:
            self._immutable[path] = encoded
            self._cache_bytes += len(encoded)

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
        key = self.immutable_key(path) if method == "GET" and data is None else None
        if key is not None and path in self._immutable:
            self.budget.check_time()
            value = json.loads(self._immutable[path])
            self.budget.check_time()
            return value
        self.budget.consume()
        result = self.api.request(path, method=method, data=data)
        self.budget.check_time()
        if key is not None:
            self.remember_immutable(path, key, result)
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
                                   minimum_head=config["minimum_head"], keys=keys, incremental=True)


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
                        repository=policy["repository"], cache_immutable=True)
    writer = BoundedApi(ledger_api, RequestBudget(limits["ledger_requests"], deadline),
                        repository=ADMIN, ledger=True, allow_write=True)
    keys = Ed25519Events(bytes.fromhex(config["public_key_der_hex"]),
                         config["public_key_sha256"], private_key)
    ledger = SignedGitDecisionLedger(writer, genesis=config["genesis"],
                                     minimum_head=config["minimum_head"], keys=keys, incremental=True)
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
