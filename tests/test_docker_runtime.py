"""Constrained Compose adapter: fixture runner only plus optional parser smoke."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import docker_runtime as d
from scripts import durable_deployment as durable
from scripts import runtime_deployment as runtime
from scripts.deployment_transaction import make_plan, TransactionError


IMG = "sha256:" + "a" * 64
REF = "example/test@sha256:" + "b" * 64
ID = "d" * 64
BEFORE = "1" * 64
AFTER = "2" * 64
UNCHANGED = "3" * 64


def model():
    service = {"image": REF, "healthcheck": {"test": ["CMD", "true"]}, "networks": ["backend"],
               "volumes": [{"type": "volume", "source": "data", "target": "/data"}],
               "ports": [{"target": 80, "published": 8120, "host_ip": "192.0.2.1", "protocol": "tcp"}]}
    worker = deepcopy(service)
    worker.pop("ports")
    return {"services": {"app": service, "worker": worker},
            "networks": {"backend": {"external": True, "name": "sample-net"}},
            "volumes": {"data": {"external": True, "name": "sample-data"}}}


def encoded(obj):
    return json.dumps(obj).encode()


class DockerAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.source = Path(tmp.name) / d.SOURCE
        self.old_model = model()
        self.new_model = deepcopy(self.old_model)
        self.new_model["services"]["app"].pop("ports")
        self.old = encoded(self.old_model)
        self.new = encoded(self.new_model)
        self.source.write_bytes(self.old)
        self.proposals = {d.SOURCE: self.new}
        self.files = make_plan("sample", {d.SOURCE: self.old}, self.proposals)
        self.plan = runtime.make_runtime_plan(self.files, [
            {"service": "app", "before": {"image": IMG, "config_sha256": BEFORE},
             "after": {"image": IMG, "config_sha256": AFTER}}],
            file_apply_digest=durable.review(self.root, self.files),
            file_rollback_digest=durable.review(self.root, self.files, action="rollback"),
            storage_compatible=True)
        self.calls = []
        self.running_hash = BEFORE
        self.health = "healthy"
        self.bad = None

    def fixture_run(self, argv, timeout):
        self.calls.append((argv, timeout))
        if argv[0] == d.DOCKER:
            command = argv[3]
            if command == "ps":
                return ((ID + "\n" + ID + "\n") if self.bad == "duplicate" else ID + "\n").encode()
            if command == "inspect":
                receipt = {"project": "sample", "service": "app", "files": self.root + "/" + d.SOURCE,
                           "working": self.root, "hash": self.running_hash,
                           "image": IMG, "running": True, "health": self.health}
                if self.bad == "labels":
                    receipt["working"] = "/different"
                if self.bad == "drift":
                    receipt["hash"] = "9" * 64
                return encoded(receipt)
            if command == "image":
                return (("sha256:" + "f" * 64) if self.bad == "image" else IMG).encode()
        elif "version" in argv:
            return b"bad-version" if self.bad == "version" else b"v5.1.1"
        elif "--help" in argv:
            return b"--no-deps --no-build --pull --force-recreate --detach" if self.bad != "help" else b""
        elif "config" in argv:
            phase = BEFORE if self.source.read_bytes() == self.old else AFTER
            if self.bad == "config":
                phase = "9" * 64
            other = "9" * 64 if self.bad == "other" else UNCHANGED
            if self.bad == "scope":
                return ("app " + phase).encode()
            return ("app " + phase + "\nworker " + other).encode()
        elif "up" in argv:
            self.running_hash = BEFORE if self.source.read_bytes() == self.old else AFTER
            return b""
        raise AssertionError("unexpected fixture command")

    def adapter(self):
        return d.Adapter(self.root, self.plan, self.files, self.proposals, d.COMPOSE[0], self.fixture_run)

    def test_reviewed_lifecycle(self):
        with patch.object(d, "_platform", return_value=d.COMPOSE[0]), patch.object(d, "_run", side_effect=self.fixture_run):
            result = d.run_reviewed(self.root, self.plan, self.files, self.proposals,
                                    approved_digest=self.plan["runtime_digest"], exclusive_maintenance=True)
        self.assertEqual(result["status"], "runtime-verified-by-adapter")
        self.assertEqual(self.source.read_bytes(), self.new)
        up = [argv for argv, _ in self.calls if "up" in argv and "--detach" in argv]
        self.assertEqual(len(up), 1)
        self.assertEqual(up[0][-8:], ["up", "--detach", "--no-deps", "--no-build", "--pull", "never",
                                     "--force-recreate", "app"])
        self.assertNotIn("worker", up[0])
        self.assertTrue((Path(self.root) / durable.PRIVATE / (self.plan["runtime_digest"] + ".complete")).exists())

    def test_validation(self):
        for value in (b"$", b"not-json", b'{"services":{},"services":{}}', b"[]"):
            with self.assertRaises(TransactionError):
                d._model(value)
        for change in (
            {"image": "latest"}, {"build": "."}, {"networks": []}, {"ports": "bad"},
            {"ports": [{"target": 80}]}, {"ports": [{"target": 80, "published": 81, "host_ip": "0.0.0.0", "protocol": "tcp"}]},
            {"ports": [{"target": 0, "published": 81, "host_ip": "192.0.2.1", "protocol": "tcp"}]},
            {"volumes": "bad"}, {"volumes": [{"type": "bind", "source": "/", "target": "/"}]},
            {"healthcheck": {}}, {"depends_on": {"worker": {"restart": True}}},
        ):
            value = model()
            value["services"]["app"].update(change)
            with self.assertRaises(TransactionError):
                d._model(encoded(value))
        for value in ({"services": {}, "networks": []},
                      {"services": {}, "networks": {"backend": {}}}, {"services": {}, "networks": {}}):
            with self.assertRaises(TransactionError):
                d._model(encoded(value))
        for value in ({"networks": {}}, {"services": {"app": self.old_model["services"]["app"]}},
                      {"services": {**self.old_model["services"], "app": {**self.old_model["services"]["app"], "restart": "always"}}}):
            with self.assertRaises(TransactionError):
                d._transition(self.old_model, {**self.old_model, **value}, ["app"])
        for raw in (b"bad", b"app bad", ("app " + BEFORE + "\napp " + BEFORE).encode()):
            with self.assertRaises(TransactionError):
                d._hashes(raw)

    def test_preflight_failures(self):
        with self.assertRaises(TransactionError):
            d.run_reviewed(self.root, self.plan, self.files, self.proposals, approved_digest="wrong")
        with patch.object(durable, "review", return_value="wrong"):
            with self.assertRaises(TransactionError):
                d.run_reviewed(self.root, self.plan, self.files, self.proposals,
                               approved_digest=self.plan["runtime_digest"], exclusive_maintenance=True)
        for bad in ("version", "help", "scope", "config", "image"):
            self.bad = bad
            with self.assertRaises(TransactionError):
                self.adapter().prepare()
        self.bad = None
        adapter = self.adapter()
        adapter.prepare()
        for bad in ("duplicate", "labels", "other"):
            self.bad = bad
            with self.assertRaises(TransactionError):
                adapter.snapshot("sample", ("app",))
        self.bad = None
        with self.assertRaises(TransactionError):
            adapter.snapshot("other", ("app",))
        with self.assertRaises(TransactionError):
            adapter.snapshot("sample", ("worker",))
        self.source.write_bytes(b"not-approved")
        with self.assertRaises(TransactionError):
            adapter.snapshot("sample", ("app",))
        with self.assertRaises(TransactionError):
            self.adapter()
        self.source.write_bytes(self.old)
        with self.assertRaises(TransactionError):
            d.Adapter(self.root, self.plan, self.files, {}, d.COMPOSE[0], self.fixture_run)

    def test_recreate_and_health(self):
        adapter = self.adapter()
        adapter.prepare()
        for bad in ("image", "drift"):
            self.bad = bad
            with self.assertRaises(TransactionError):
                adapter.recreate("sample", "app", IMG)
        self.bad = None
        self.assertTrue(adapter.recreate("sample", "app", IMG))
        self.assertTrue(adapter.wait_healthy("sample", "app", 30))
        self.assertFalse(adapter.wait_healthy("sample", "app", 0))
        self.health = "starting"
        with patch.object(d.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 31]), patch.object(d.time, "sleep"):
            self.assertFalse(adapter.wait_healthy("sample", "app", 30))
        self.assertTrue(adapter.apply(self.files, self.plan["file_apply_digest"]))
        self.assertTrue(adapter.rollback(self.files, self.plan["file_rollback_digest"]))

    def test_journal_refuses_repeat(self):
        adapter = self.adapter()
        with self.assertRaises(TransactionError):
            with adapter.locked("sample"):
                raise TransactionError("fixture")
        state = Path(self.root) / durable.PRIVATE
        self.assertTrue((state / (self.plan["runtime_digest"] + ".failed")).exists())
        with self.assertRaises(TransactionError):
            with adapter.locked("sample"):
                pass

    def test_platform_guard(self):
        with patch.object(d.os, "geteuid", return_value=1):
            with self.assertRaises(TransactionError):
                d._platform()
        with patch.object(d.os, "geteuid", return_value=0), patch.object(d.platform, "release", return_value="standard"), patch.object(d.os.path, "exists", return_value=False), patch.object(d.os.path, "lexists", return_value=False), patch.object(d, "_trusted"):
            with self.assertRaises(TransactionError):
                d._platform()
            with patch.object(d.os.path, "exists", side_effect=lambda p: p == d.COMPOSE[0]):
                self.assertEqual(d._platform(), d.COMPOSE[0])
        def info(mode, uid=0):
            return type("Info", (), {"st_mode": mode, "st_uid": uid})()
        with patch.object(d.os, "lstat", side_effect=[info(stat.S_IFDIR | 0o755), info(stat.S_IFREG | 0o755)]):
            d._trusted("/bin/docker")
        with patch.object(d.os, "lstat", return_value=info(stat.S_IFDIR | 0o777)):
            with self.assertRaises(TransactionError):
                d._trusted("/bin/docker")
        with patch.object(d.os, "lstat", return_value=info(stat.S_IFREG | 0o644)):
            with self.assertRaises(TransactionError):
                d._trusted("/docker")
        with patch.object(d.os, "lstat", return_value=info(stat.S_IFSOCK | 0o660)):
            d._trusted("/socket", socket=True)

    def test_bounded_process(self):
        self.assertEqual(d._run([sys.executable, "-c", "print('fixture')"], 5), b"fixture\n")
        with self.assertRaises(TransactionError):
            d._run([sys.executable, "-c", "raise SystemExit(2)"], 5)
        with patch.object(d, "MAX_OUTPUT", 4):
            with self.assertRaises(TransactionError):
                d._run([sys.executable, "-c", "print('fixture')"], 5)
        with self.assertRaises(TransactionError):
            d._run([sys.executable, "-c", "import time; time.sleep(2)"], 0.01)

    @unittest.skipUnless(shutil.which("docker"), "Compose parser unavailable")
    def test_real_parser_only(self):
        # No daemon command. The redacted fixture only exercises config hashing.
        result = subprocess.run(["docker", "compose", "--project-name", "sample",
                                 "--project-directory", self.root, "--env-file", "/dev/null",
                                 "-f", str(self.source), "config", "--hash=*"],
                                capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertEqual(set(d._hashes(result.stdout)), {"app", "worker"})
