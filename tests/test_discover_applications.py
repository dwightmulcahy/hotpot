import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scripts import discover_applications as discovery


def declared(name, role=None, app=None, **extra):
    return {"service": name, "role": role, "app_id": app, "managed": role == "core",
            "depends_on": [], "image": "example/app:1", "container_ports": ["8080/tcp"],
            "healthcheck": True, "volume_refs": ["data"], **extra}


def runtime(project, service, digit, **extra):
    return {"project": project, "service": service, "instance": digit * 64, "running": True,
            "network_mode": "bridge", "networks": ["demo-net"], "published": [], **extra}


def model(project, services):
    return {"project": project, "working_dir": "/example/config",
            "compose_files": ["/example/config/base.yaml", "/example/config/resource.yml"],
            "services": services}


def fixture():
    return {"schema": 1, "topology": {"schema": 1, "networks": [{"id": "demo-net", "ipv6": False}],
            "runtime": [runtime("demo", "web", "a"), runtime("demo", "tasks", "b"),
                        runtime("security", "gateway", "c")]},
            "compose": [model("demo", [declared("web", "backend", "demo"),
                        declared("tasks", "worker", "demo", depends_on=["web"])]),
                        model("security", [declared("gateway", "core", "demo")])]}
    

class DiscoveryTests(unittest.TestCase):
    def test_group_without_guessing(self):
        value = fixture()
        value["topology"]["runtime"][2]["published"] = [{"address": "192.0.2.10", "port": 8120}]
        report = discovery.discover(value)
        self.assertEqual(report["protection"], "unverified")
        self.assertEqual(report["applications"][0]["status"], "candidate")
        self.assertEqual(len(report["applications"][0]["members"]), 3)
        project = report["projects"][0]
        self.assertEqual(project["compose_files"], value["compose"][0]["compose_files"])
        worker = project["services"][0]
        self.assertEqual(worker["declared"]["depends_on"], ["web"])
        self.assertEqual(report["networks"], [{"id": "demo-net", "ipv6": False}])
        self.assertEqual(discovery.discover(value), report)

    def test_ambiguous_and_unmanaged(self):
        value = fixture()
        value["compose"][0]["working_dir"] = None
        value["compose"][0]["services"][0]["role"] = None
        value["compose"][0]["services"][1]["depends_on"] = ["unknown"]
        value["compose"][1]["services"][0]["app_id"] = None
        value["topology"]["runtime"].pop(1)
        value["topology"]["runtime"].extend(
            [runtime(discovery.UNMANAGED, "d" * 64, "d"), runtime("unmapped", "service", "e")])
        report = discovery.discover(value)
        self.assertEqual(report["applications"][0]["status"], "needs-input")
        self.assertEqual(set(report["applications"][0]["reasons"]),
                        {"ambiguous-backend", "ambiguous-core", "unclassified-member", "unresolved-project"})
        projects = {project["project"]: project for project in report["projects"]}
        self.assertEqual(projects[discovery.UNMANAGED]["status"], "unmanaged")
        self.assertEqual(projects["unmapped"]["status"], "needs-input")
        self.assertEqual(set(projects["demo"]["reasons"]), {"missing-compose-references",
                        "unclassified-service", "unresolved-service-dependency", "service-runtime-unknown"})
        self.assertIn("unmapped-runtime-service", projects["unmapped"]["reasons"])

    def test_ports_and_optional_fields(self):
        value = fixture()
        value["topology"]["runtime"][0]["published"] = [{"address": "0.0.0.0", "port": 8120}]
        value["topology"]["runtime"][2]["published"] = [{"address": "192.0.2.10", "port": 8120}]
        value["compose"][0]["services"].append(declared("control", "dashboard", image=None, volume_refs=[]))
        self.assertEqual(discovery.discover(value)["potential_port_conflicts"],
                         [{"first": ["demo", "web"], "second": ["security", "gateway"], "port": 8120}])

    def test_reject_malformed_and_unprojected(self):
        mutations = [
            (("schema",), True),
            (("topology", "networks"), [{"id": "demo-net", "ipv6": False}] * 2),
            (("compose",), {}),
            (("compose", 0, "project"), discovery.UNMANAGED),
            (("compose", 0, "working_dir"), "/example/../unsafe"),
            (("compose", 0, "working_dir"), "relative"),
            (("compose", 0, "compose_files"), ["/example/secret.env"]),
            (("compose", 0, "compose_files"), ["/example/base.yaml"] * 2),
            (("compose", 0, "services"), [declared("web"), declared("web")]),
            (("compose", 0, "services", 0, "role"), "bogus"),
            (("compose", 0, "services", 0, "app_id"), "Bad:App"),
            (("compose", 0, "services", 0, "role"), "dashboard"),
            (("compose", 0, "services", 0, "role"), "core"),
            (("compose", 0, "services", 0, "depends_on"), ["web"]),
            (("compose", 0, "services", 0, "image"), "https://user:secret@example.com"),
            (("compose", 0, "services", 0, "container_ports"), ["nonsense"]),
            (("compose", 0, "services", 0, "container_ports"), ["65536/tcp"]),
            (("compose", 0, "services", 0, "environment"), {"TOKEN": "SECRET"}),
            (("topology", "runtime", 0, "instance"), "bad"),
            (("topology", "runtime", 0, "project"), discovery.UNMANAGED),
            (("topology", "runtime", 0, "network_mode"), "unsupported"),
            (("topology", "runtime", 0, "networks"), ["unknown"]),
        ]
        for path, replacement in mutations:
            value = fixture()
            owner = value
            for segment in path[:-1]:
                owner = owner[segment]
            owner[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                discovery.discover(value)
        value = fixture()
        value["compose"].append(copy.deepcopy(value["compose"][0]))
        with self.assertRaises(ValueError):
            discovery.discover(value)
        value = fixture()
        value["topology"]["runtime"].append(copy.deepcopy(value["topology"]["runtime"][0]))
        with self.assertRaises(ValueError):
            discovery.discover(value)

    def test_bounds_and_cli(self):
        value = fixture()
        with patch.object(discovery, "MAX_RECORDS", 0), self.assertRaises(ValueError):
            discovery.discover(value)
        # Many overlapping bindings cause a bounded refusal, never an oversized output.
        value = fixture()
        for item in value["topology"]["runtime"]:
            item["published"] = [{"address": "0.0.0.0", "port": port} for port in range(8000, 8100)]
        with self.assertRaises(ValueError):
            discovery.discover(value)
        value = fixture()
        def invoke(data):
            output = io.StringIO()
            with patch.object(discovery.sys, "argv", ["discover"]), patch.object(
                    discovery.sys, "stdin", io.TextIOWrapper(io.BytesIO(data))), redirect_stdout(output):
                code = discovery.main()
            return code, json.loads(output.getvalue())
        self.assertEqual(invoke(json.dumps(value).encode())[0], 0)
        self.assertEqual(invoke(b'{"schema":1,"schema":2}'), (2, {"schema": 1, "status": "invalid-input"}))
        self.assertEqual(invoke(b"x" * (discovery.LIMIT + 1))[0], 2)


if __name__ == "__main__":
    unittest.main()
