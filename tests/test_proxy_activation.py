"""Offline generated-scaffold activation review and mock transaction tests."""
from contextlib import contextmanager
from copy import deepcopy
from io import BytesIO, StringIO
import json
import unittest

from scripts import proxy_activation as a
from scripts.compose_scaffold import generate_scaffold
from test_compose_scaffold import BASE, specification, effective_models


def record(ident, image, config, bindings=None):
    return {"id": ident * 64, "image": "sha256:" + image * 64, "config": config * 64,
            "healthy": True, "bindings": bindings or []}


def bundle():
    spec = specification()
    scaffold = generate_scaffold(BASE, spec)
    models = list(effective_models(scaffold))
    return {"source": BASE, "spec": spec, "models": models,
            "before": {"app": record("a", "1", "2", [["192.0.2.10", 8121, 8080]]),
                       "worker": record("b", "3", "4")},
            "original_hashes": {"app": "2" * 64, "worker": "4" * 64},
            "candidate_hashes": {"app": "5" * 64, "worker": "4" * 64, "edge": "6" * 64},
            "proxy_image": "sha256:" + "7" * 64, "firewall_receipt": "8" * 64,
            "mount_receipt": "9" * 64, "file_apply_digest": "d" * 64,
            "file_rollback_digest": "e" * 64}


class Fixture:
    def __init__(self, value):
        self.plan, _ = a.make_plan(value)
        self.before = self.plan["before"]
        self.current = deepcopy(self.before)
        self.staged = False
        self.events = []
        self.phases = []
        self.receipts = []
        self.bad = None

    @contextmanager
    def locked(self, project):
        self.events.append(("lock", project))
        yield

    def snapshot(self, project):
        return deepcopy(self.current)

    def preflight(self, plan):
        self.events.append(("preflight",))
        return self.bad != "preflight"

    def record(self, digest, phase, proxy_id):
        if self.bad == "journal" and phase == "proxy-created":
            return False
        self.phases.append(phase)
        self.receipts.append({"activation_digest": digest, "phase": phase, "proxy_id": proxy_id})
        return True

    def stage_candidate(self, plan, candidate, digest):
        self.events.append(("stage", digest))
        self.staged = True
        return self.bad != "stage"

    def recreate_backend(self, project, service, image):
        self.events.append(("backend", project, service, image))
        if self.bad == "backend":
            return False
        self.current["app"] = record("c", "1", "5") if self.staged else record(
            "f", "1", "2", [["192.0.2.10", 8121, 8080]])
        if self.bad == "worker":
            self.current["worker"]["id"] = "f" * 64
        return True

    def wait_healthy(self, project, service, seconds):
        self.events.append(("health", service, seconds))
        return self.bad != service

    def backend_ports_denied(self, plan):
        self.events.append(("denied",))
        return self.bad != "denied"

    def launch_exact_proxy(self, project, proxy, image):
        self.events.append(("launch", project, proxy, image))
        self.current["edge"] = record("d", "7", "6", [["192.0.2.10", 8121, 18081]])
        if self.bad == "launch":
            raise RuntimeError("receipt lost")
        if self.bad == "proxy-drift":
            self.current["edge"]["config"] = "f" * 64
        return "d" * 64

    def ingress_verified(self, plan):
        return self.bad not in ("ingress", "remove", "rollback")

    def remove_exact_new_proxy(self, project, proxy, ident):
        self.events.append(("remove", project, proxy, ident))
        if self.bad == "remove":
            return False
        del self.current[proxy]
        return True

    def rollback(self, plan, digest):
        self.events.append(("rollback", digest))
        self.staged = False
        return self.bad != "rollback"


class Activation(unittest.TestCase):
    def setUp(self):
        self.value = bundle()
        self.plan, self.scaffold = a.make_plan(self.value)
        self.fixture = Fixture(self.value)

    def execute(self, fixture=None, approval=None):
        fixture = self.fixture if fixture is None else fixture
        return a.execute(self.value, fixture, fixture, fixture,
                         approved_digest=approval or self.plan["activation_digest"],
                         exclusive_maintenance=True)

    def test_candidate_and_success(self):
        self.assertEqual(self.plan["candidate_sha256"], a._digest(self.scaffold.candidate))
        self.assertNotIn("fixture.env", str(self.plan))
        self.assertNotIn("/synthetic/secrets", str(self.plan))
        result = self.execute()
        self.assertEqual(result["status"], "verified-by-injected-adapter")
        self.assertEqual(self.fixture.phases, list(a.PHASES))
        self.assertLess(self.fixture.events.index(("denied",)), next(i for i, event in enumerate(
            self.fixture.events) if event[0] == "launch"))
        self.assertEqual(a.verify(self.value, self.fixture.current, "d" * 64)["physical_isolation_verified"], False)
        self.assertEqual(a.review_journal(self.fixture.receipts, self.plan["activation_digest"])["status"], "completed-receipt")

    def test_recover_exact_proxy_only(self):
        for bad in ("edge", "ingress", "denied", "backend", "app"):
            fixture = Fixture(self.value)
            fixture.bad = bad
            # For 'app' failed health receipt before activation, health returns
            # false again during rollback; operator must recover manually.
            with self.assertRaises(ActivationErrorAlias):
                self.execute(fixture)
            removed = [event for event in fixture.events if event[0] == "remove"]
            self.assertEqual(len(removed), int(bad in ("edge", "ingress")))
            if removed:
                self.assertEqual(removed[0], ("remove", "fixture", "edge", "d" * 64))
            self.assertNotIn("worker", str([event for event in fixture.events if event[0] == "backend"]))
            if bad not in ("app",):
                self.assertEqual(a.review_journal(fixture.receipts, self.plan["activation_digest"])["status"], "rollback-receipt")

    def test_manual_recovery_no_unidentified_remove(self):
        for bad in ("launch", "proxy-drift", "worker", "journal", "stage"):
            fixture = Fixture(self.value)
            fixture.bad = bad
            with self.assertRaises(ActivationErrorAlias):
                self.execute(fixture)
            self.assertFalse(any(event[0] == "remove" for event in fixture.events))
            self.assertIn(a.review_journal(fixture.receipts, self.plan["activation_digest"])["status"], ("manual-recovery", "interrupted"))

    def test_recovery_failure(self):
        for bad in ("remove", "rollback"):
            fixture = Fixture(self.value)
            fixture.bad = bad
            with self.assertRaisesRegex(a.ActivationError, "manual recovery"):
                self.execute(fixture)
            self.assertEqual(a.review_journal(fixture.receipts, self.plan["activation_digest"])["status"], "manual-recovery")

    def test_preflight_and_verify_refusals(self):
        with self.assertRaises(a.ActivationError):
            self.execute(approval="wrong")
        self.fixture.bad = "preflight"
        with self.assertRaises(a.ActivationError):
            self.execute()
        self.assertFalse(self.fixture.staged)
        self.fixture.bad = None
        self.fixture.current["app"]["id"] = "e" * 64
        with self.assertRaises(a.ActivationError):
            self.execute()
        self.fixture.current = deepcopy(self.fixture.before)
        self.execute()
        for broken in ({"id": "a" * 64}, {"healthy": False}, {"bindings": []}):
            current = deepcopy(self.fixture.current)
            current["edge"].update(broken)
            with self.assertRaises(a.ActivationError):
                a.verify(self.value, current, "d" * 64)
        current = deepcopy(self.fixture.current)
        current["app"]["id"] = "a" * 64
        with self.assertRaises(a.ActivationError):
            a.verify(self.value, current, "d" * 64)

    def test_plan_invalid_evidence(self):
        for change in (lambda b: b.update(extra=True), lambda b: b.update(models=[]),
                       lambda b: b["spec"].update(public_ingress="enabled"),
                       lambda b: b["before"].pop("worker"),
                       lambda b: b["before"]["worker"].update(healthy=False),
                       lambda b: b["before"]["worker"].update(id="a" * 64),
                       lambda b: b["before"]["app"].update(bindings=[]),
                       lambda b: b["before"]["worker"].update(bindings=[["192.0.2.10", 8121, 8080]]),
                       lambda b: b["before"]["worker"].update(bindings=[["bad", 1, 2]]),
                       lambda b: b["before"]["worker"].update(bindings=[["192.0.2.1", True, 2]]),
                       lambda b: b["before"]["worker"].update(bindings=[["192.0.2.1", 1, 2]] * 2),
                       lambda b: b["before"]["worker"].update(bindings="bad"),
                       lambda b: b["before"]["worker"].update(bindings=[[]]),
                       lambda b: b["before"]["worker"].update(image="latest"),
                       lambda b: b["before"]["worker"].update(extra=True),
                       lambda b: b["original_hashes"].update(app="f" * 64),
                       lambda b: b["candidate_hashes"].pop("edge"),
                       lambda b: b["candidate_hashes"].update(worker="f" * 64),
                       lambda b: b.update(file_rollback_digest=b["file_apply_digest"]),
                       lambda b: b.update(mount_receipt="not-a-digest")):
            bad = deepcopy(self.value)
            change(bad)
            with self.assertRaises(a.ActivationError):
                a.make_plan(bad)

    def test_journal_and_cli(self):
        digest = self.plan["activation_digest"]
        def receipts(phases):
            if not isinstance(phases, list):
                return phases
            return [{"activation_digest": digest, "phase": phase, "proxy_id": None} for phase in phases]
        for phases, expected in (([], "not-started"), (["started"], "interrupted"),
                                 (["started", "manual-recovery"], "manual-recovery")):
            self.assertEqual(a.review_journal(receipts(phases), digest)["status"], expected)
        for invalid in (None, ["unknown"], ["started", "rollback-intent"], ["started", 1],
                        ["started", "stage-intent", "backend-intent", "rollback-intent", "files-restored"]):
            with self.assertRaises(a.ActivationError):
                a.review_journal(receipts(invalid), digest)
        def invoke(command, value):
            stream = BytesIO(value if isinstance(value, bytes) else json.dumps(value).encode())
            output = StringIO()
            code = a.main([command], stream=stream, output=output)
            return code, json.loads(output.getvalue())
        self.assertEqual(invoke("plan", self.value)[0], 0)
        self.execute()
        self.assertEqual(invoke("verify", {"bundle": self.value, "observed": self.fixture.current,
                                          "proxy_id": "d" * 64})[0], 0)
        self.assertEqual(invoke("verify", {})[0], 2)
        self.assertEqual(invoke("review-journal", {"bundle": self.value, "entries": self.fixture.receipts})[0], 0)
        wrong = deepcopy(self.fixture.receipts)
        wrong[-1]["proxy_id"] = "f" * 64
        with self.assertRaises(a.ActivationError):
            a.review_journal(wrong, digest)
        wrong = deepcopy(self.fixture.receipts)
        wrong[0]["proxy_id"] = "f" * 64
        with self.assertRaises(a.ActivationError):
            a.review_journal(wrong, digest)
        self.assertEqual(invoke("review-journal", {})[0], 2)
        self.assertEqual(invoke("plan", b"x" * (a.LIMIT + 1))[0], 2)
        self.assertEqual(invoke("plan", b'{"x":1,"x":2}')[0], 2)


ActivationErrorAlias = a.ActivationError
