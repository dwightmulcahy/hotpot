import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scripts import collect_project_discovery as collector
from scripts import discover_applications as discovery


INSTANCE = "a" * 64
NETWORK = "b" * 64
OTHER_INSTANCE = "c" * 64
MODEL = {"schema": 1, "projects": [{"project": "demo", "working_dir": "/example/config",
         "compose_files": ["/example/config/base.yml", "/example/config/resources.yml"],
         "config": {"services": {"not-a-standard-name": {
             "labels": {"io.hotpot.role": "backend", "io.hotpot.instance-id": "demo"}}}}}]}


def raw_container():
    return {"instance": INSTANCE, "project": "demo", "service": "not-a-standard-name",
            "running": True, "mode": "demo-net", "configured": {"8080/tcp": [{"HostIp": "", "HostPort": "8120"}]},
            "published": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8120"}]}, "networks": ["demo-net"],
            "metadata": {
                "image_id": "sha256:" + "d" * 64, "image_ref": "example/image:latest",
                "working_dir": "/example/config",
                "compose_files": "/example/config/base.yml,/example/config/resources.yml",
                "role": "backend", "app_id": "demo", "managed": "false",
                "container_ports": ["8080/tcp"], "healthcheck": True, "health_status": "healthy",
                "volume_refs": ["demo-data", "demo-data"],
                "network_addresses": [{"network": "demo-net", "ipv4": "172.20.0.3", "ipv6": ""}],
            }}


def fake_capture(raw=None, *, network_records=None, ids=None, mutate=False):
    raw = raw_container() if raw is None else raw
    networks = network_records or [{"instance": NETWORK, "name": "demo-net", "driver": "bridge", "ipv6": False}]
    ids = [INSTANCE] if ids is None else ids
    count = 0
    calls = []
    def run(args):
        nonlocal count
        calls.append(args)
        if args[0] == "ps":
            count += 1
            if mutate and count > 1:
                return b""
            return b"".join(json.dumps(value).encode() + b"\n" for value in ids)
        if args[:2] == ["network", "ls"]:
            return b"".join(json.dumps(value["instance"]).encode() + b"\n" for value in networks)
        if args[:2] == ["network", "inspect"]:
            return json.dumps(next(value for value in networks if value["instance"] == args[-1])).encode()
        if args[0] == "inspect":
            assert args[4] == collector.DISCOVERY_FORMAT
            return json.dumps(raw).encode()
        raise AssertionError(args)
    return run, calls


class SelectedProjectDiscoveryTests(unittest.TestCase):
    def test_exact_project_capture_and_unresolved_model(self):
        run, calls = fake_capture()
        topology = collector.capture_projects(["demo"], run)
        item = topology["runtime"][0]
        self.assertEqual(item["metadata"]["image_id"], "sha256:" + "d" * 64)
        self.assertEqual(item["metadata"]["image_ref"], "example/image:latest")
        self.assertEqual(item["metadata"]["volume_refs"], ["demo-data"])
        self.assertEqual(item["metadata"]["network_addresses"], [{"network": "demo-net",
                         "ipv4": "172.20.0.3", "ipv6": None}])
        self.assertTrue(all("label=com.docker.compose.project=demo" in args for args in calls if args[0] == "ps"))
        self.assertNotIn(".Config.Env", collector.DISCOVERY_FORMAT)
        self.assertNotIn(".Source", collector.DISCOVERY_FORMAT)
        report = discovery.discover({"schema": 1, "topology": topology, "compose": []})
        self.assertEqual(report["projects"][0]["working_dir"], "/example/config")
        self.assertEqual(report["projects"][0]["compose_files"], ["/example/config/base.yml", "/example/config/resources.yml"])
        self.assertEqual(report["applications"][0]["id"], "demo")
        self.assertEqual(report["applications"][0]["status"], "needs-input")
        self.assertEqual(report["protection"], "unverified")
        raw = raw_container()
        raw["metadata"]["compose_files"] = None
        raw["metadata"]["working_dir"] = None
        raw["metadata"]["role"] = None
        raw["metadata"]["app_id"] = None
        raw["metadata"]["managed"] = None
        raw["metadata"]["health_status"] = None
        raw["metadata"]["network_addresses"][0]["ipv6"] = "fd00::2"
        run, _ = fake_capture(raw)
        meta = collector.capture_projects(["demo"], run)["runtime"][0]["metadata"]
        self.assertEqual(meta["compose_files"], [])
        self.assertIsNone(meta["role"])
        self.assertEqual(meta["network_addresses"][0]["ipv6"], "fd00::2")

    def test_capture_rejects_malformed_and_scope_drift(self):
        for selection in ([], ["a", "a"], ["../bad"], ["Upper"], "demo"):
            with self.assertRaises(ValueError):
                collector.capture_projects(selection, lambda _args: None)
        mutations = (
            ("project", "other"), ("instance", "wrong"),
            ("metadata", {}), ("metadata.working_dir", True),
            ("metadata.role", "unknown"), ("metadata.app_id", "Bad:ID"),
            ("metadata.compose_files", ["a.yml"]), ("metadata.compose_files", "/example/secrets.env"),
            ("metadata.managed", "yes"), ("metadata.image_id", "bad"), ("metadata.image_ref", None),
            ("metadata.volume_refs", {}), ("metadata.network_addresses", {}),
            ("metadata.network_addresses", [{"network": "other", "ipv4": "172.20.0.2", "ipv6": ""}]),
            ("metadata.network_addresses", [{"network": "demo-net", "ipv4": 1, "ipv6": ""}]),
            ("metadata.network_addresses", [{"network": "demo-net", "ipv4": "fd00::1", "ipv6": ""}]),
            ("metadata.network_addresses", [{"network": "demo-net", "ipv4": "fe80::1%eth0", "ipv6": ""}]),
            ("metadata.health_status", "unknown"),
        )
        for key, value in mutations:
            raw = raw_container()
            owner = raw
            if "." in key:
                first, key = key.split(".", 1)
                owner = raw[first]
            owner[key] = value
            run, _ = fake_capture(raw)
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                collector.capture_projects(["demo"], run)
        run, _ = fake_capture(mutate=True)
        with self.assertRaisesRegex(ValueError, "changed"):
            collector.capture_projects(["demo"], run)
        run, _ = fake_capture(network_records=[
            {"instance": NETWORK, "name": "demo-net", "driver": "bridge", "ipv6": False},
            {"instance": "e" * 64, "name": "demo-net", "driver": "bridge", "ipv6": False}])
        with self.assertRaisesRegex(ValueError, "ambiguous network"):
            collector.capture_projects(["demo"], run)
        run, _ = fake_capture(ids=[INSTANCE, INSTANCE])
        with self.assertRaises(ValueError):
            collector.capture_projects(["demo"], run)
        run, _ = fake_capture(ids=[INSTANCE])
        with self.assertRaisesRegex(ValueError, "ambiguous selected"):
            collector.capture_projects(["demo", "other"], run)

    def test_discovery_reconciles_declared_and_runtime_metadata(self):
        run, _ = fake_capture()
        topology = collector.capture_projects(["demo"], run)
        model = collector.project(MODEL)["compose"]
        baseline = {"schema": 1, "topology": topology, "compose": model}
        report = discovery.discover(baseline)
        self.assertNotIn("compose-reference-mismatch", report["projects"][0]["reasons"])
        changed = copy.deepcopy(baseline)
        changed["compose"][0]["working_dir"] = "/example/other"
        changed["compose"][0]["services"][0]["role"] = "worker"
        reasons = discovery.discover(changed)["projects"][0]["reasons"]
        self.assertIn("compose-reference-mismatch", reasons)
        self.assertIn("observed-label-mismatch", reasons)
        changed = copy.deepcopy(baseline)
        extra = copy.deepcopy(changed["topology"]["runtime"][0])
        extra["service"] = "second"
        extra["instance"] = OTHER_INSTANCE
        extra["metadata"]["working_dir"] = "/example/other"
        changed["topology"]["runtime"].append(extra)
        self.assertIn("conflicting-compose-references", discovery.discover(changed)["projects"][0]["reasons"])
        changed = copy.deepcopy(baseline)
        del changed["topology"]["runtime"][0]["running"]
        with self.assertRaises(ValueError):
            discovery.discover(changed)
        changed = copy.deepcopy(baseline)
        changed["topology"]["runtime"][0]["metadata"]["network_addresses"] = []
        with self.assertRaisesRegex(ValueError, "disagree"):
            discovery.discover(changed)
        changed = copy.deepcopy(baseline)
        changed["topology"]["runtime"][0]["metadata"]["network_addresses"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            discovery.discover(changed)

    def test_cli_requires_explicit_read_and_valid_input(self):
        run, _ = fake_capture()
        topology = collector.capture_projects(["demo"], run)
        def invoke(args, data=b""):
            output = io.StringIO()
            with patch.object(collector.sys, "argv", ["discover", *args]), patch.object(
                    collector.sys, "stdin", io.TextIOWrapper(io.BytesIO(data))), patch.object(
                    collector, "capture_projects", return_value=topology) as capture, redirect_stdout(output):
                code = collector.main()
            return code, json.loads(output.getvalue()), capture
        code, result, capture = invoke(["--project", "demo"])
        self.assertEqual((code, result["status"]), (2, "authorization-required"))
        capture.assert_not_called()
        args = ["--project", "demo", "--authorize-local-docker-read"]
        code, result, capture = invoke(args)
        self.assertEqual(code, 0)
        capture.assert_called_once_with(["demo"])
        self.assertEqual(result["selection"]["port_conflict_scope"], "selected-projects-only")
        self.assertEqual(result["evidence_source"], "local-docker-projection")
        code, result, _ = invoke(args + ["--with-model"], json.dumps(MODEL).encode())
        self.assertEqual(code, 0)
        self.assertEqual(result["selection"]["missing_projects"], [])
        changed = copy.deepcopy(MODEL)
        changed["projects"][0]["project"] = "other"
        for data in (json.dumps(changed).encode(), b"x" * (collector.LIMIT + 1), b'{"schema":1,"schema":2}'):
            code, result, capture = invoke(args + ["--with-model"], data)
            self.assertEqual((code, result["status"]), (1, "discovery-unavailable"))
            capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
