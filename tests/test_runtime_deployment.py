"""Pure injected runtime rehearsal; no local Docker or subprocess calls."""
from contextlib import contextmanager
from copy import deepcopy
import unittest

from scripts.deployment_transaction import make_plan, TransactionError
from scripts import runtime_deployment as r


class Fixture:
    def __init__(self, services):
        self.before = {e["service"]: e["before"] for e in services}
        self.after = {e["service"]: e["after"] for e in services}
        self.state = {name: {**value, "healthy": True} for name, value in self.before.items()}
        self.events = []
        self.staged = False
        self.fail_health = None
        self.fail_apply = False
        self.fail_rollback = False
        self.fail_recreate = False
        self.drift = False

    @contextmanager
    def locked(self, project):
        self.events.append(("lock", project))
        yield

    def snapshot(self, project, names):
        self.events.append(("snapshot", project, names))
        return deepcopy(self.state)

    def apply(self, file_plan, digest):
        self.events.append(("apply", digest))
        self.staged = True
        return not self.fail_apply

    def rollback(self, file_plan, digest):
        self.events.append(("rollback", digest))
        self.staged = False
        return not self.fail_rollback

    def recreate(self, project, service, image):
        self.events.append(("recreate", project, service, image))
        if self.fail_recreate:
            return False
        identity = self.after[service] if self.staged else self.before[service]
        self.state[service] = {**identity, "healthy": True}
        return True

    def wait_healthy(self, project, service, seconds):
        self.events.append(("health", project, service, seconds))
        if self.fail_health == service and self.staged:
            self.state[service]["healthy"] = False
            if self.drift:
                self.state[service]["config_sha256"] = "f" * 64
            return False
        return True


class Runtime(unittest.TestCase):
    def setUp(self):
        self.files = make_plan("sample", {"compose.yaml": b"old"}, {"compose.yaml": b"new"})
        self.services = [{"service": name,
                          "before": {"image": "sha256:" + "a" * 64, "config_sha256": "b" * 64},
                          "after": {"image": "sha256:" + "a" * 64, "config_sha256": "c" * 64}}
                         for name in ("backend", "worker", "proxy")]
        self.kwargs = {"file_apply_digest": "d" * 64, "file_rollback_digest": "e" * 64,
                       "storage_compatible": True}
        self.plan = r.make_runtime_plan(self.files, self.services, **self.kwargs)
        self.fixture = Fixture(self.services)

    def execute(self, fixture=None):
        fixture = self.fixture if fixture is None else fixture
        return r.execute(fixture, fixture, self.plan, self.files,
                         approved_digest=self.plan["runtime_digest"], exclusive_maintenance=True)

    def test_success_and_scope(self):
        self.assertEqual(r.rehearsal(self.fixture, self.plan, self.files)["status"], "runtime-rehearsed")
        self.assertEqual(self.execute()["status"], "runtime-verified-by-adapter")
        recreate = [event for event in self.fixture.events if event[0] == "recreate"]
        self.assertEqual([event[2] for event in recreate], ["backend", "worker", "proxy"])
        self.assertEqual({event[1] for event in recreate}, {"sample"})
        self.assertTrue(all(event[3] == "sha256:" + "a" * 64 for event in recreate))
        self.assertTrue(all(event[2] == ("backend", "worker", "proxy")
                            for event in self.fixture.events if event[0] == "snapshot"))

    def test_health_failure_rollback(self):
        self.fixture.fail_health = "worker"
        with self.assertRaisesRegex(TransactionError, "original runtime restored"):
            self.execute()
        recreate = [event[2] for event in self.fixture.events if event[0] == "recreate"]
        self.assertEqual(recreate, ["backend", "worker", "worker", "backend"])
        self.assertIn(("rollback", "e" * 64), self.fixture.events)
        self.assertFalse(self.fixture.staged)

    def test_unknown_or_failed_recovery(self):
        self.fixture.fail_health = "worker"
        self.fixture.drift = True
        with self.assertRaisesRegex(TransactionError, "manual recovery"):
            self.execute()
        self.assertNotIn(("rollback", "e" * 64), self.fixture.events)
        fixture = Fixture(self.services)
        fixture.fail_health = "worker"
        fixture.fail_rollback = True
        with self.assertRaisesRegex(TransactionError, "manual recovery"):
            self.execute(fixture)
        fixture = Fixture(self.services)
        fixture.fail_recreate = True
        with self.assertRaises(TransactionError):
            self.execute(fixture)

    def test_stale_or_bad_health(self):
        for change in ({"config_sha256": "f" * 64}, {"healthy": False}, {"healthy": "false"},
                       {"unexpected": True}):
            fixture = Fixture(self.services)
            fixture.state["worker"].update(change)
            with self.assertRaises(TransactionError):
                self.execute(fixture)
            self.assertFalse(fixture.staged)
        self.fixture.state["unknown"] = {}
        with self.assertRaises(TransactionError):
            self.execute()

    def test_approvals_and_invalid_plans(self):
        with self.assertRaises(TransactionError):
            r.execute(self.fixture, self.fixture, self.plan, self.files)
        for services in ([], [None], [self.services[0], self.services[0]],
                         [{**self.services[0], "after": self.services[0]["before"]}],
                         [{**self.services[0], "before": {"image": "latest", "config_sha256": "a" * 64}}],
                         [{**self.services[0], "before": {"image": "sha256:" + "d" * 64,
                                                       "config_sha256": "a" * 64}}],
                         [{**self.services[0], "before": {"bad": 1}}]):
            with self.assertRaises(TransactionError):
                r.make_runtime_plan(self.files, services, **self.kwargs)
        with self.assertRaises(TransactionError):
            r.make_runtime_plan(self.files, self.services, **{**self.kwargs, "storage_compatible": False})
        with self.assertRaises(TransactionError):
            r.make_runtime_plan(make_plan("sample", {}, {}), self.services, **self.kwargs)
        for plan in ({}, {**self.plan, "runtime_digest": "f" * 64}):
            with self.assertRaises(TransactionError):
                r.validate_runtime_plan(plan, self.files)

    def test_stage_failure_no_runtime_mutation(self):
        self.fixture.fail_apply = True
        with self.assertRaisesRegex(TransactionError, "file staging failed"):
            self.execute()
        self.assertFalse(any(event[0] == "recreate" for event in self.fixture.events))
