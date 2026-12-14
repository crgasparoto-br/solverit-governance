"""Authenticated M4a ledger candidate; no keys, provisioning or approval route."""
from __future__ import annotations

import hashlib
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .controller import Blocked, canonical, strict_json
from .decision_ledger import DIGEST, MAX_EVENT_BYTES, REF, GitDecisionLedger, _require
from .m2_transport import ADMIN

OPENSSL = "/usr/bin/openssl"
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
SIGNATURE = re.compile(r"[0-9a-f]{128}\Z")


class Ed25519Events:
    """The verification key is pinned separately from the public Git ref."""

    def __init__(self, public_der: bytes, pin: str, private_key: Path | None = None):
        _require(type(public_der) is bytes and len(public_der) == 44
                 and public_der.startswith(SPKI_PREFIX), "invalid Ed25519 public key")
        _require(type(pin) is str and DIGEST.fullmatch(pin) is not None
                 and hashlib.sha256(public_der).hexdigest() == pin, "ledger public key pin differs")
        self.public_der = public_der
        self.private_key = private_key

    @staticmethod
    def _run(arguments: list[str]) -> None:
        try:
            result = subprocess.run([OPENSSL, *arguments], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                    check=False, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Blocked("ledger cryptographic operation unavailable") from exc
        _require(result.returncode == 0, "ledger signature operation failed")

    def sign(self, message: bytes) -> bytes:
        key = self.private_key
        _require(isinstance(key, Path) and key.is_absolute() and not key.is_symlink(),
                 "protected signing key is required")
        info = key.lstat()
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_mode & 0o077 == 0, "signing key must be a private ordinary file")
        with tempfile.TemporaryDirectory(prefix="m4-sign-") as directory:
            path = Path(directory)
            (path / "message").write_bytes(message)
            self._run(["pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                       "-in", str(path / "message"), "-out", str(path / "signature")])
            signature = (path / "signature").read_bytes()
        self.verify(message, signature)
        return signature

    def verify(self, message: bytes, signature: bytes) -> None:
        _require(type(signature) is bytes and len(signature) == 64, "invalid ledger signature")
        with tempfile.TemporaryDirectory(prefix="m4-verify-") as directory:
            path = Path(directory)
            (path / "public.der").write_bytes(self.public_der)
            (path / "message").write_bytes(message)
            (path / "signature").write_bytes(signature)
            self._run(["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                       "-inkey", str(path / "public.der"), "-in", str(path / "message"),
                       "-sigfile", str(path / "signature")])


class SignedGitDecisionLedger(GitDecisionLedger):
    """Only signed v2 events are admitted; the old unsigned prototype is not migrated."""

    def __init__(self, api: Any, *, genesis: str, keys: Ed25519Events, minimum_head: str | None = None,
                 incremental: bool = False):
        super().__init__(api, genesis=genesis, minimum_head=minimum_head, incremental=incremental)
        _require(isinstance(keys, Ed25519Events), "pinned ledger key required")
        self.keys = keys

    def message(self, event: dict[str, Any], parent: str) -> bytes:
        return canonical({"domain": "solverit-decision-ledger-v2", "repository": ADMIN,
                          "ref": "refs/heads/" + REF, "genesis": self.genesis,
                          "parent": parent, "event": event})

    def encode_event(self, event: dict[str, Any], parent: str) -> bytes:
        _require(event.get("version") == 2, "signed ledger requires v2 event")
        signature = self.keys.sign(self.message(event, parent))
        return canonical({"schema_version": 1, "event": event, "signature": signature.hex()})

    def decode_event(self, raw: bytes, parent: str) -> dict[str, Any]:
        envelope = strict_json(raw, limit=MAX_EVENT_BYTES)
        _require(canonical(envelope) == raw and set(envelope) == {"schema_version", "event", "signature"}
                 and type(envelope["schema_version"]) is int and envelope["schema_version"] == 1
                 and type(envelope["event"]) is dict and envelope["event"].get("version") == 2
                 and type(envelope["signature"]) is str
                 and SIGNATURE.fullmatch(envelope["signature"]) is not None,
                 "signed ledger envelope differs")
        event = envelope["event"]
        self.keys.verify(self.message(event, parent), bytes.fromhex(envelope["signature"]))
        return event
