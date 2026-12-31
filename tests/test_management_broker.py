from dataclasses import replace
import hashlib
import json
import threading
import unittest

from hotpot.management_broker import (
    Artifact, Broker, Enrollment, MemoryApprovals, Peer, Refused, SignedApproval,
    canonical, issue_approval, parse_request,
)

KEY = b"k" * 32
ENTRY = Enrollment("example", (1, 2), ("app", "worker"), ("apply", "rollback"), (1000,), (0,))
ARTIFACT = Artifact("example", "apply", "a" * 64, "b" * 64, "c" * 64, ("app",), False, True)
PEER = Peer(1000)
APPROVER = Peer(0)


def request(nonce="d" * 32, **changes):
    return canonical({"schema": 1, "project": "example", "action": "apply", "plan_digest": "a" * 64,
                      "artifact_digest": "b" * 64, "services": ["app"], "nonce": nonce, **changes})


def approve(raw, entry=ENTRY, artifact=ARTIFACT, peer=PEER, approver=APPROVER,
            start=100, end=200, **flags):
    return issue_approval(KEY, raw, entry, artifact, peer, approver, start, end,
                          **{"maintenance": True, "public_exposure": False, "disruptive": True, **flags})


class BrokerTest(unittest.TestCase):
    def setUp(self):
        self.store = MemoryApprovals()
        self.broker = Broker([ENTRY], [ARTIFACT], KEY, self.store, enabled=True)

    def install(self, raw, approval=None):
        self.store.add(parse_request(raw).nonce, approve(raw) if approval is None else approval)

    def auth(self, raw=None, peer=PEER, observed="c" * 64, now=150):
        return self.broker.authorize(request() if raw is None else raw, peer, observed, now)

    def test_default_disabled_and_one_shot(self):
        raw = request()
        self.install(raw)
        disabled = Broker([ENTRY], [ARTIFACT], KEY, self.store)
        self.assertEqual(disabled.authorize(raw, PEER, "c" * 64, 150), {"status": "disabled", "execution": False})
        self.assertEqual(self.auth(raw), {"status": "authorized-rehearsal-only", "execution": False})
        self.assertEqual(self.auth(raw), {"status": "refused", "execution": False})
        with self.assertRaises(Refused):
            self.install(raw)
        self.assertEqual(self.auth(request("e" * 32))["status"], "refused")

    def test_request_scope_and_untrusted_fields(self):
        raw = request()
        self.install(raw)
        for changed in (request(project="other"), request(action="rollback"), request(plan_digest="e" * 64),
                        request(artifact_digest="e" * 64), request(services=["app", "worker"]),
                        request(root="/tmp"), request(cmd="shell"), request(credential="secret"),
                        request(uid=0), request(schema=True), request(action=["apply"]),
                        request(nonce="x"), request(services=["worker", "app"]),
                        request(services=[]), request(services=["app", "app"]),
                        request(services=["../app"]), request(project="../other"),
                        request(plan_digest="x"), raw + b" ", b'{"schema":1,"schema":1}', b"x" * 8193,
                        b"", b"null", b"\xff"):
            with self.subTest(changed=changed[:50]):
                self.assertEqual(self.auth(changed)["status"], "refused")
        for peer in (None, {"uid": 1000}, Peer(0), Peer(999), Peer(True)):
            self.assertEqual(self.auth(raw, peer=peer)["status"], "refused")
        self.assertEqual(self.auth(raw, observed="x")["status"], "refused")
        self.assertEqual(self.auth(raw, observed="f" * 64)["status"], "refused")
        self.assertEqual(self.auth(raw)["status"], "authorized-rehearsal-only")

    def test_approval_expiry_and_independence(self):
        raw = request()
        for flags in ({"maintenance": False}, {"public_exposure": True}, {"disruptive": False}):
            with self.assertRaises(Refused):
                approve(raw, **flags)
        for principal in (PEER, Peer(999), None):
            with self.assertRaises(Refused):
                approve(raw, approver=principal)
        with self.assertRaises(Refused):
            approve(raw, peer=Peer(999))
        for start, end in ((0, 100), (100, 100), (100, 401), (True, 200)):
            with self.assertRaises(Refused):
                approve(raw, start=start, end=end)
        self.install(raw)
        self.assertEqual(self.auth(raw, now=99)["status"], "refused")
        self.assertEqual(self.auth(raw, now=200)["status"], "refused")
        self.assertEqual(self.auth(raw, now=150)["status"], "refused")  # clock moved backwards
        self.assertEqual(self.auth(raw, now=True)["status"], "refused")
        public = replace(ARTIFACT, public_exposure=True)
        rec = approve(raw, artifact=public, public_exposure=True)
        store = MemoryApprovals()
        store.add(parse_request(raw).nonce, rec)
        broker = Broker([ENTRY], [public], KEY, store, enabled=True)
        self.assertEqual(broker.authorize(raw, PEER, "c" * 64, 150)["status"], "authorized-rehearsal-only")

    def test_signature_scope_and_malformed_approval(self):
        raw = request()
        good = approve(raw)
        for signed in (replace(good, signature="0" * 64), replace(good, body=good.body + b" "),
                       approve(request("e" * 32)), approve(raw, entry=replace(ENTRY, root_identity=(1, 3)))):
            store = MemoryApprovals()
            store.add(parse_request(raw).nonce, signed)
            broker = Broker([ENTRY], [ARTIFACT], KEY, store, enabled=True)
            self.assertEqual(broker.authorize(raw, PEER, "c" * 64, 150)["status"], "refused")
        for bad in (None, SignedApproval(b"", "x"), SignedApproval(b"x" * 8193, "a" * 64),
                    SignedApproval(b"data", "é" * 64)):
            with self.assertRaises(Refused):
                self.store.add(parse_request(raw).nonce, bad)
        with self.assertRaises(Refused):
            self.store.add("wrong", good)

    def test_protected_record_semantics(self):
        import hotpot.management_broker as model
        raw = request()
        body = json.loads(approve(raw).body)
        for altered in ({**body, "schema": True}, {**body, "requester": True}, {**body, "approver": 1000},
                        {**body, "maintenance": False}, {**body, "public_exposure": True},
                        {**body, "disruptive": False}, {**body, "expires_at": 501},
                        {**body, "issued_at": True}, {**body, "nonce": "e" * 32},
                        {**body, "request_digest": hashlib.sha256(b"other").hexdigest()},
                        {**body, "unknown": True}):
            data = canonical(altered)
            signed = SignedApproval(data, model._sign(KEY, data))
            store = MemoryApprovals()
            store.add(parse_request(raw).nonce, signed)
            broker = Broker([ENTRY], [ARTIFACT], KEY, store, enabled=True)
            self.assertEqual(broker.authorize(raw, PEER, "c" * 64, 150)["status"], "refused")

    def test_enrollment_and_artifact_validation(self):
        for entry in (None, replace(ENTRY, project="bad/path"), replace(ENTRY, root_identity=(1, -1)),
                      replace(ENTRY, services=("worker", "app")), replace(ENTRY, actions=("shell",)),
                      replace(ENTRY, requesters=()), replace(ENTRY, requesters=(1000, 999)),
                      replace(ENTRY, approvers=(1000,))):
            with self.assertRaises(Refused):
                Broker([entry], [], KEY, self.store)
        for artifact in (None, replace(ARTIFACT, project="other"), replace(ARTIFACT, action="shell"),
                         replace(ARTIFACT, expected_observed="bad"), replace(ARTIFACT, services=("other",)),
                         replace(ARTIFACT, public_exposure=1)):
            with self.assertRaises(Refused):
                Broker([ENTRY], [artifact], KEY, self.store)
        for enrollments, artifacts, key, store, enabled in (
            ([ENTRY, ENTRY], [], KEY, self.store, True),
            ([ENTRY], [ARTIFACT, ARTIFACT], KEY, self.store, True),
            ([ENTRY], [], b"short", self.store, True),
            ([ENTRY], [], KEY, {}, True),
            ([ENTRY], [], KEY, self.store, 1),
            ([ENTRY] * 65, [], KEY, self.store, True),
            ([ENTRY], [ARTIFACT] * 257, KEY, self.store, True),
        ):
            with self.assertRaises(Refused):
                Broker(enrollments, artifacts, key, store, enabled=enabled)

    def test_atomic_concurrent_consumption(self):
        raw = request()
        self.install(raw)
        start = threading.Barrier(3)
        results = []
        def worker():
            start.wait(timeout=2)
            results.append(self.auth(raw)["status"])
        workers = [threading.Thread(target=worker) for _ in range(2)]
        for worker in workers:
            worker.start()
        start.wait(timeout=2)
        for worker in workers:
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
        self.assertCountEqual(results, ["authorized-rehearsal-only", "refused"])
