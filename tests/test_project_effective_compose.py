import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scripts import discover_applications, project_effective_compose


def fixture():
    return {"schema": 1, "projects": [{
        "project": "demo", "working_dir": "/example/config",
        "compose_files": ["/example/base.yaml", "/example/override.yml"],
        "config": {
            "name": "demo",
            "services": {
                "not-standard-gateway": {
                    "image": "example/gateway@sha256:" + "a" * 64,
                    "labels": {"io.hotpot.managed": "true", "io.hotpot.role": "core",
                               "io.hotpot.instance-id": "demo"},
                    "ports": [{"target": 8080}, {"target": 8443, "protocol": "tcp"}],
                    "depends_on": {"app": {"condition": "service_healthy",
                                           "required": True, "restart": False}},
                    "healthcheck": {"present": True, "disable": False},
                },
                "app": {
                    "image": "example/app:latest",
                    "labels": {"io.hotpot.role": "backend", "io.hotpot.instance-id": "demo"},
                    "expose": ["8080", "8080/tcp", "53/udp"],
                    "volumes": [{"type": "volume", "source": "data"},
                                {"type": "volume"}, {"type": "bind"}, {"type": "tmpfs"}],
                    "healthcheck": {"present": True, "disable": True},
                },
                "tasks": {
                    "labels": {"io.hotpot.role": "worker", "io.hotpot.instance-id": "demo"},
                    "depends_on": {"app": {}},
                    "volumes": [{"type": "volume", "source": "data"}],
                },
                "unclassified": {},
            },
            "volumes": {"data": {"name": "external-data", "external": True}},
        },
    }]}


class EffectiveComposeProjectionTests(unittest.TestCase):
    def test_project_and_discover(self):
        value = fixture()
        result = project_effective_compose.project(value)
        self.assertEqual(project_effective_compose.project(value), result)
        compose = result["compose"]
        self.assertEqual(compose[0]["compose_files"], ["/example/base.yaml", "/example/override.yml"])
        services = {row["service"]: row for row in compose[0]["services"]}
        self.assertEqual(services["app"]["container_ports"], ["53/udp", "8080/tcp"])
        self.assertEqual(services["app"]["volume_refs"], ["data"])
        self.assertFalse(services["app"]["healthcheck"])
        self.assertEqual(services["not-standard-gateway"]["depends_on"], ["app"])
        self.assertTrue(services["not-standard-gateway"]["managed"])
        self.assertTrue(services["not-standard-gateway"]["healthcheck"])
        self.assertEqual(services["not-standard-gateway"]["container_ports"], ["8080/tcp", "8443/tcp"])
        self.assertTrue(services["not-standard-gateway"]["image"].startswith("example/gateway@sha256:"))
        self.assertNotIn("image_id", services["not-standard-gateway"])
        self.assertEqual(services["tasks"]["depends_on"], ["app"])
        self.assertIsNone(services["unclassified"]["role"])
        topology = {"schema": 1, "runtime": [], "networks": []}
        discovery = discover_applications.discover({"schema": 1, "compose": compose, "topology": topology})
        self.assertEqual(discovery["projects"][0]["status"], "needs-input")
        self.assertEqual(discovery["protection"], "unverified")

    def test_reject_unknown_fields_and_invalid_input(self):
        mutations = [
            (("schema",), True),
            (("projects",), {}),
            (("projects", 0, "config", "name"), "conflict"),
            (("projects", 0, "config", "services"), []),
            (("projects", 0, "config", "services", "app", "environment"), {"TOKEN": "SECRET"}),
            (("projects", 0, "config", "services", "app", "labels"), {"com.secret": "SECRET"}),
            (("projects", 0, "config", "services", "app", "labels"), {"io.hotpot.managed": "yes"}),
            (("projects", 0, "config", "services", "app", "labels"), {"io.hotpot.role": "unknown"}),
            (("projects", 0, "config", "services", "app", "depends_on"), {"tasks": {"condition": "invalid"}}),
            (("projects", 0, "config", "services", "app", "depends_on"), {"tasks": {"restart": "true"}}),
            (("projects", 0, "config", "services", "app", "expose"), [80]),
            (("projects", 0, "config", "services", "app", "ports"), [{"target": True}]),
            (("projects", 0, "config", "services", "app", "ports"), [{"target": 80, "protocol": "icmp"}]),
            (("projects", 0, "config", "services", "app", "ports"), [{"target": 80, "published": "80"}]),
            (("projects", 0, "config", "services", "app", "healthcheck"), {"test": ["CMD", "SECRET"]}),
            (("projects", 0, "config", "services", "app", "healthcheck"), {"present": False, "disable": "true"}),
            (("projects", 0, "config", "services", "app", "volumes"), [{"type": "bind", "source": "/secret"}]),
            (("projects", 0, "config", "services", "app", "volumes"), [{"type": "npipe"}]),
            (("projects", 0, "config", "services", "app", "volumes"), [{"type": "volume", "source": "missing"}]),
            (("projects", 0, "config", "volumes"), {"data": {"driver_opts": {"password": "SECRET"}}}),
        ]
        for path, replacement in mutations:
            value = fixture()
            owner = value
            for segment in path[:-1]:
                owner = owner[segment]
            owner[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError) as error:
                project_effective_compose.project(value)
            self.assertNotIn("SECRET", str(error.exception))

    def test_duplicate_and_total_service_limit(self):
        value = fixture()
        value["projects"].append(copy.deepcopy(value["projects"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            project_effective_compose.project(value)
        value = fixture()
        value["projects"][0]["config"]["services"] = {f"item{i}": {} for i in range(256)}
        value["projects"].append({"project": "extra", "working_dir": None, "compose_files": [],
                                  "config": {"services": {"other": {}}}})
        with self.assertRaisesRegex(ValueError, "service count"):
            project_effective_compose.project(value)
        value["projects"][0]["config"]["services"]["overflow"] = {}
        with self.assertRaisesRegex(ValueError, "mapping"):
            project_effective_compose.project(value)

    def test_cli_result_and_fixed_error(self):
        def invoke(data):
            output = io.StringIO()
            with patch.object(project_effective_compose.sys, "stdin", io.TextIOWrapper(io.BytesIO(data))), patch.object(
                    project_effective_compose.sys, "argv", ["project"]), redirect_stdout(output):
                code = project_effective_compose.main()
            return code, json.loads(output.getvalue())
        self.assertEqual(invoke(json.dumps(fixture()).encode())[0], 0)
        self.assertEqual(invoke(b'{"schema":1,"schema":2}'), (2, {"schema": 1, "status": "invalid-input"}))
        self.assertEqual(invoke(b"x" * (project_effective_compose.LIMIT + 1))[0], 2)


if __name__ == "__main__":
    unittest.main()
