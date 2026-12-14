import base64
import copy
import hashlib
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from src.controller import Blocked, canonical
from src.decision_ledger import GitDecisionLedger


GENESIS = "a" * 40


def event(kind, comment, operation, **extra):
    return {"version": 1, "kind": kind, "pull_request": 22, "comment_id": comment,
            "operation": f"{operation:032x}", **extra}


def decision(comment, operation):
    return event("decision", comment, operation, identity_sha256="1" * 64,
                 policy_sha256="2" * 64, evidence_sha256="3" * 64, review_sha256="4" * 64)


class GitApi:
    def __init__(self):
        self.head = GENESIS
        self.objects = {}
        self.lock = threading.Lock()
        self.barrier = None
        self.uncertain = False
        self.fail_before_write = False

    def store(self, kind, value):
        sha = hashlib.sha1(kind.encode() + canonical(value)).hexdigest()
        self.objects[(kind, sha)] = copy.deepcopy(value)
        return sha

    def request(self, path, *, method="GET", data=None):
        if method == "GET" and "/git/ref/heads/" in path:
            return {"ref": "refs/heads/solverit-decision-ledger", "object": {"sha": self.head}}
        if method == "GET":
            kind, sha = path.rsplit("/", 2)[-2:]
            if (kind, sha) not in self.objects:
                raise Blocked("object not found")
            return copy.deepcopy(self.objects[(kind, sha)])
        if method == "POST" and path.endswith("/git/blobs"):
            raw = base64.b64decode(data["content"])
            sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            self.objects[("blobs", sha)] = {"sha": sha, "encoding": "base64",
                                            "content": data["content"], "size": len(raw)}
            return {"sha": sha}
        if method == "POST" and path.endswith("/git/trees"):
            row = {"tree": copy.deepcopy(data["tree"]), "truncated": False}
            sha = self.store("trees", row)
            self.objects[("trees", sha)]["sha"] = sha
            return {"sha": sha}
        if method == "POST" and path.endswith("/git/commits"):
            row = {"tree": {"sha": data["tree"]},
                   "parents": [{"sha": parent} for parent in data["parents"]]}
            sha = self.store("commits", row)
            self.objects[("commits", sha)]["sha"] = sha
            return {"sha": sha}
        if method == "PATCH" and "/git/refs/heads/" in path:
            if self.barrier:
                self.barrier.wait(timeout=5)
            with self.lock:
                if self.fail_before_write:
                    raise Blocked("write unavailable")
                commit = self.objects[("commits", data["sha"])]
                if data["force"] is not False or commit["parents"][0]["sha"] != self.head:
                    raise Blocked("non-fast-forward")
                self.head = data["sha"]
            if self.uncertain:
                raise Blocked("lost acknowledgement")
            return {"object": {"sha": self.head}}
        raise AssertionError((method, path))


class DecisionLedgerTests(unittest.TestCase):
    def test_restart_history_and_revocation_watermark(self):
        api = GitApi()
        first = GitDecisionLedger(api, genesis=GENESIS)
        first.append(decision(11, 1))
        first.append(event("observe", 12, 2))
        restarted = GitDecisionLedger(api, genesis=GENESIS)
        _, state, _ = restarted.read()
        self.assertEqual(state[22], {"watermark": 12, "status": "observed", "decision": None})
        with self.assertRaisesRegex(Blocked, "watermark"):
            restarted.append(decision(11, 3))
        restarted.append(decision(12, 4))
        restarted.append(event("revoke", 12, 5))
        _, state, _ = first.read()
        self.assertEqual(state[22]["status"], "revoked")
        first.append(decision(12, 4))
        self.assertIsNone(first.read()[1][22]["decision"])
        with self.assertRaisesRegex(Blocked, "eligible"):
            first.append(decision(12, 6))
        first.append(decision(13, 7))
        self.assertEqual(first.read()[1][22]["decision"]["comment_id"], 13)

    def test_uncertain_ack_and_operation_replay(self):
        api = GitApi()
        api.uncertain = True
        store = GitDecisionLedger(api, genesis=GENESIS)
        original = decision(11, 1)
        commit = store.append(original)
        self.assertEqual(store.append(original), commit)
        with self.assertRaisesRegex(Blocked, "reused"):
            store.append(decision(12, 1))

    def test_write_failure_and_history_limit_do_not_advance_ref(self):
        api = GitApi()
        store = GitDecisionLedger(api, genesis=GENESIS)
        api.fail_before_write = True
        with self.assertRaisesRegex(Blocked, "uncertain outcome"):
            store.append(decision(11, 1))
        self.assertEqual(api.head, GENESIS)
        api.fail_before_write = False
        store.append(decision(11, 1))
        head = api.head
        with patch("src.decision_ledger.MAX_EVENTS", 1):
            with self.assertRaisesRegex(Blocked, "bound"):
                store.append(decision(12, 2))
        self.assertEqual(api.head, head)

    def test_two_writers_do_not_overwrite_each_other(self):
        api = GitApi()
        api.barrier = threading.Barrier(2)
        stores = [GitDecisionLedger(api, genesis=GENESIS), GitDecisionLedger(api, genesis=GENESIS)]

        def append(index):
            try:
                return stores[index].append(decision(11 + index, index + 1))
            except Blocked:
                return "blocked"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(append, range(2)))
        self.assertEqual(results.count("blocked"), 1)
        self.assertEqual(len(stores[0].read()[2]), 1)

    def test_modified_blob_and_wrong_genesis_fail_closed(self):
        api = GitApi()
        store = GitDecisionLedger(api, genesis=GENESIS)
        store.append(decision(11, 1))
        commit = api.objects[("commits", api.head)]
        tree = api.objects[("trees", commit["tree"]["sha"])]
        blob = api.objects[("blobs", tree["tree"][0]["sha"])]
        blob["content"] = base64.b64encode(b"tampered").decode()
        with self.assertRaisesRegex(Blocked, "content differs"):
            store.read()
        with self.assertRaises(Blocked):
            GitDecisionLedger(api, genesis="b" * 40).read()


if __name__ == "__main__":
    unittest.main()
