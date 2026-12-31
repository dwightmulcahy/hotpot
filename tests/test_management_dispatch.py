from contextlib import contextmanager, nullcontext
from dataclasses import replace
import unittest
from unittest.mock import patch

from hotpot.management_broker import Artifact, Broker, Enrollment, Peer, Refused, MemoryApprovals, canonical, issue_approval
from hotpot.management_journal import DurableApprovals, initialize_journal
from hotpot import management_journal as journal
from hotpot.management_dispatch import Acceptance, DispatchReview, DisposableRuntime, RuntimeSnapshot, receipt_digest

KEY = b"k" * 32
NONCE = "d" * 32
ENTRY = Enrollment("example", (1, 2), ("app", "worker"), ("apply", "rollback"), (1000,), (0,))
RECEIPT = Acceptance("example", "apply", "a" * 64, "b" * 64, "c" * 64, "d" * 64,
                     (1, 2), ("app",), "1" * 40, "e" * 64,
                     ("effective-compose-validated", "privilege-scope-validated", "rollback-rehearsal-passed",
                      "runtime-rehearsal-passed", "security-reviewed"), 100, 200)
ARTIFACT = Artifact("example", "apply", "a" * 64, "b" * 64, "c" * 64, ("app",), False, True,
                    receipt_digest(RECEIPT))
STATE = RuntimeSnapshot("example", (1, 2), ("app", "worker"), "1" * 40, "e" * 64, "c" * 64)
PEER = Peer(1000)
APPROVER = Peer(0)


def request(nonce=NONCE, **changes):
    return canonical({"schema": 1, "project": "example", "action": "apply",
                      "plan_digest": "a" * 64, "artifact_digest": "b" * 64,
                      "services": ["app"], "nonce": nonce, **changes})


class DispatchTest(unittest.TestCase):
    @contextmanager
    def setup_review(self, *, artifact=ARTIFACT, receipt=RECEIPT, state=STATE,
                     failure=None, enabled=True, broker_enabled=True, approve=True):
        data = {"journal.lock": b""}
        def publish(fd, name, value):
            if name in data:
                raise FileExistsError
            data[name] = value
        with patch.object(journal, "_locked", side_effect=lambda *args, **kwargs: nullcontext(1)), patch.object(journal, "_identity", return_value=[1, 2]), patch.object(journal, "_entries", side_effect=lambda _: list(data)), patch.object(journal, "_read", side_effect=lambda fd, name: data.get(name)), patch.object(journal, "_publish", side_effect=publish):
            initialize_journal("/private")
            store = DurableApprovals("/private")
            if approve:
                store.add(NONCE, issue_approval(KEY, request(), ENTRY, artifact, PEER, APPROVER,
                                               100, 200, maintenance=True, public_exposure=False, disruptive=True))
            broker = Broker([ENTRY], [artifact], KEY, store, enabled=broker_enabled)
            runtime = DisposableRuntime([state], failure=failure)
            review = DispatchReview(broker, runtime, [] if receipt is None else [receipt], enabled=enabled)
            yield review, runtime, data, store

    def test_default_disabled_and_complete(self):
        for enabled, broker_enabled in ((False, True), (True, False)):
            with self.setup_review(enabled=enabled, broker_enabled=broker_enabled) as (review, runtime, data, _):
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150),
                                 {"status": "disabled", "execution": False})
                self.assertEqual(runtime.calls, [])
                self.assertNotIn("consumed-" + NONCE + ".json", data)
        with self.setup_review() as (review, runtime, data, _):
            result = review.rehearse(request(), PEER, lambda: 150)
            self.assertEqual(result, {"status": "rehearsal-complete", "execution": False})
            self.assertEqual(runtime.snapshot("example").observed_digest, RECEIPT.expected_after)
            self.assertEqual(runtime.calls, [("example", "apply")])
            self.assertIn("consumed-" + NONCE + ".json", data)
            self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(len(runtime.calls), 1)

    def test_scope_and_stale_receipts(self):
        for state in (replace(STATE, root_identity=(1, 3)), replace(STATE, services=("worker",)),
                      replace(STATE, services=("app", "other", "worker")),
                      replace(STATE, source_revision="2" * 40), replace(STATE, effective_model_digest="f" * 64),
                      replace(STATE, observed_digest="f" * 64), replace(STATE, project="other")):
            with self.setup_review(state=state) as (review, runtime, data, _):
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
                self.assertEqual(runtime.calls, [])
                self.assertNotIn("consumed-" + NONCE + ".json", data)
        with self.setup_review() as (review, runtime, data, _):
            for raw, peer, now in ((request(), None, 150), (request(), Peer(999), 150),
                                   (request(project="other"), PEER, 150),
                                   (request(services=["worker"]), PEER, 150), (request(root="/tmp"), PEER, 150),
                                   (request(), PEER, 99), (request(), PEER, 200), (request(), PEER, True)):
                self.assertEqual(review.rehearse(raw, peer, lambda: now)["status"], "refused")
            self.assertEqual(runtime.calls, [])
            self.assertNotIn("consumed-" + NONCE + ".json", data)
        with self.setup_review(receipt=None) as (review, runtime, _, _):
            self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(runtime.calls, [])
        with self.setup_review(approve=False) as (review, runtime, _, _):
            self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(runtime.calls, [])

    def test_after_consumption_recheck(self):
        for timestamps in (iter([150, 151]), iter([150, 149])):
            with self.setup_review() as (review, runtime, data, _):
                status = review.rehearse(request(), PEER, lambda: next(timestamps))["status"]
                self.assertEqual(status, "re-review-required")
                self.assertIn("consumed-" + NONCE + ".json", data)
                self.assertEqual(runtime.calls, [])
        with self.setup_review() as (review, runtime, data, _):
            with patch.object(runtime, "snapshot", side_effect=[STATE, replace(STATE, source_revision="2" * 40)]):
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "re-review-required")
            self.assertIn("consumed-" + NONCE + ".json", data)
            self.assertEqual(runtime.calls, [])

    def test_failure_and_manual_recovery(self):
        for failure, status in (("unchanged", "rehearsal-failed-unchanged"),
                                ("partial", "manual-recovery-required"),
                                ("postcondition", "manual-recovery-required")):
            with self.setup_review(failure=failure) as (review, runtime, data, store):
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], status)
                self.assertIn("consumed-" + NONCE + ".json", data)
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
                self.assertEqual(len(runtime.calls), 1)
                if failure != "unchanged":
                    with self.assertRaises(Refused):
                        runtime.snapshot("example")
                    fresh = "9" * 32
                    store.add(fresh, issue_approval(KEY, request(fresh), ENTRY, ARTIFACT, PEER, APPROVER,
                                                   100, 200, maintenance=True, public_exposure=False, disruptive=True))
                    self.assertEqual(review.rehearse(request(fresh), PEER, lambda: 150)["status"], "refused")
                    self.assertEqual(len(runtime.calls), 1)
        for failure in ("partial", None):
            with self.setup_review(failure=failure) as (review, runtime, _, _):
                with patch.object(runtime, "snapshot", side_effect=[STATE, STATE, RuntimeError("unavailable")]):
                    self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "manual-recovery-required")
                with self.assertRaises(Refused):
                    runtime.snapshot("example")

    def test_lock_contention_and_invalid_enrollment(self):
        with self.setup_review() as (review, runtime, data, _):
            with runtime.locked("example"):
                self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(runtime.calls, [])
            self.assertNotIn("consumed-" + NONCE + ".json", data)
            for receipts in ([RECEIPT, RECEIPT], [None], [replace(RECEIPT, checks=())],
                             [replace(RECEIPT, expected_after=RECEIPT.expected_before)],
                             [replace(RECEIPT, plan_digest="bad")],
                             [replace(RECEIPT, source_revision="bad")],
                             [replace(RECEIPT, expires_at=10001)]):
                with self.assertRaises(Refused):
                    DispatchReview(review.broker, runtime, receipts)
            for broker, candidate, enabled in ((None, runtime, True), (review.broker, None, True),
                                                (review.broker, runtime, 1),
                                                (Broker([ENTRY], [ARTIFACT], KEY, MemoryApprovals()), runtime, True)):
                with self.assertRaises(Refused):
                    DispatchReview(broker, candidate, [RECEIPT], enabled=enabled)
        for states, failure in (([STATE], "other"), ([STATE, STATE], None), ([None], None)):
            with self.assertRaises(Refused):
                DisposableRuntime(states, failure=failure)
        with self.assertRaises(Refused):
            receipt_digest(None)
        with self.assertRaises(Refused):
            Broker([ENTRY], [replace(ARTIFACT, acceptance_digest="bad")], KEY, MemoryApprovals())

    def test_receipt_digest_bound_to_approval_scope(self):
        changed = replace(RECEIPT, expected_after="9" * 64)
        with self.setup_review(receipt=changed) as (review, runtime, _, _):
            self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(runtime.calls, [])
        # Wrong digest in enrollment binds approval to another receipt, which
        # the reviewer refuses rather than accepting caller-supplied metadata.
        artifact = replace(ARTIFACT, acceptance_digest="9" * 64)
        with self.setup_review(artifact=artifact) as (review, runtime, _, _):
            self.assertEqual(review.rehearse(request(), PEER, lambda: 150)["status"], "refused")
            self.assertEqual(runtime.calls, [])
