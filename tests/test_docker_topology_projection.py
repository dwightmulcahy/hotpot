from copy import deepcopy
from io import StringIO
import json
import subprocess
import time
import unittest
from unittest.mock import MagicMock, patch

from scripts import collect_docker_topology as projection


CONTAINER = "a" * 64
NETWORK = "b" * 64
SECOND = "c" * 64


class FakeDocker:
    def __init__(self):
        self.records = {
            CONTAINER: {"instance": CONTAINER, "project": "test-app", "service": "web",
                        "running": True, "mode": "test-network", "configured": {},
                        "published": {"8080/tcp": None}, "networks": ["test-network"]},
            NETWORK: {"instance": NETWORK, "name": "test-network", "driver": "bridge", "ipv6": False},
        }
        self.ids = [CONTAINER]
        self.networks = [NETWORK]
        self.calls = []
        self.changed = False

    def __call__(self, args):
        self.calls.append(args)
        if args[0] == "ps":
            assert args == ["ps", "--all", "--no-trunc", "--format", "{{json .ID}}"]
            ids = self.ids if len(self.calls) == 1 or not self.changed else []
            return b"".join(json.dumps(v).encode() + b"\n" for v in ids)
        if args[:2] == ["network", "ls"]:
            assert args == ["network", "ls", "--no-trunc", "--format", "{{json .ID}}"]
            return b"".join(json.dumps(v).encode() + b"\n" for v in self.networks)
        if args[:2] == ["network", "inspect"]:
            assert args[:-1] == ["network", "inspect", "--format", projection.NETWORK_FORMAT]
        else:
            assert args[:-1] == ["inspect", "--type", "container", "--format", projection.CONTAINER_FORMAT]
        return json.dumps(self.records[args[-1]]).encode()


class DockerProjectionTests(unittest.TestCase):
    def test_projection(self):
        fake = FakeDocker()
        result = projection.capture(fake)
        self.assertEqual(result["runtime"][0], {
            "project": "test-app", "service": "web", "instance": CONTAINER,
            "running": True, "network_mode": "bridge", "networks": ["test-network"],
            "published": []})
        self.assertEqual(result["networks"], [{"id": "test-network", "ipv6": False}])
        self.assertNotIn(".Config.Env", projection.CONTAINER_FORMAT)
        self.assertNotIn("json .Config.Labels", projection.CONTAINER_FORMAT)
        self.assertNotIn("json .NetworkSettings.Networks", projection.CONTAINER_FORMAT)
        self.assertEqual(len(fake.calls), 6)

    def test_port_bindings(self):
        fake = FakeDocker()
        record = fake.records[CONTAINER]
        record["configured"] = {"8080/tcp": [{"HostIp": "", "HostPort": "8121"}]}
        record["published"] = {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8121"},
                                          {"HostIp": "::", "HostPort": "8121"}]}
        self.assertEqual(projection.capture(fake)["runtime"][0]["published"], [
            {"address": "0.0.0.0", "port": 8121}, {"address": "::", "port": 8121}])
        record["configured"]["8080/tcp"][0]["HostPort"] = ""
        self.assertEqual(len(projection.capture(fake)["runtime"][0]["published"]), 2)
        record["configured"]["8080/tcp"][0].update(HostIp="127.0.0.1", HostPort="8121")
        with self.assertRaises(ValueError):
            projection.capture(fake)
        record["configured"]["8080/tcp"][0].update(HostIp="", HostPort="8121")
        record["running"] = False
        record["published"] = None
        self.assertEqual(len(projection.capture(fake)["runtime"][0]["published"]), 2)
        record["configured"]["8080/tcp"][0]["HostPort"] = ""
        with self.assertRaises(ValueError):
            projection.capture(fake)

    def test_modes_and_unmanaged(self):
        for mode, driver, expected, attached in [
                ("host", "host", "host", []), ("none", "null", "none", []),
                ("container:" + CONTAINER, "bridge", "shared", ["test-network"]),
                ("overlay", "overlay", "unknown", ["test-network"])]:
            fake = FakeDocker()
            fake.records[CONTAINER].update(mode=mode, project=None, service="")
            fake.records[NETWORK]["driver"] = driver
            result = projection.capture(fake)["runtime"][0]
            self.assertEqual(result["network_mode"], expected)
            self.assertEqual(result["networks"], attached)
            self.assertEqual(result["project"], projection.UNMANAGED)

    def test_invalid_and_incomplete(self):
        mutations = [
            lambda f: f.records[CONTAINER].update(instance=SECOND),
            lambda f: f.records[NETWORK].update(instance=SECOND),
            lambda f: f.records[CONTAINER].update(project="", service="web"),
            lambda f: f.records[CONTAINER].update(project=projection.UNMANAGED),
            lambda f: f.records[CONTAINER].update(mode=12),
            lambda f: f.records[CONTAINER].update(networks=["unknown"]),
            lambda f: f.records[CONTAINER].update(Env=["password=secret"]),
            lambda f: f.records[CONTAINER].update(published=[]),
            lambda f: f.records[CONTAINER].update(published={"invalid": None}),
            lambda f: f.records[CONTAINER].update(published={"99999/tcp": None}),
            lambda f: f.records[CONTAINER].update(published={"80/tcp": {}}),
            lambda f: f.records[CONTAINER].update(published={"80/tcp": [{"HostIp": "x", "HostPort": "2"}]}),
            lambda f: f.records[CONTAINER].update(published={"80/tcp": [{"HostIp": "::1%eth0", "HostPort": "2"}]}),
            lambda f: f.records[CONTAINER].update(
                configured={"81/tcp": [{"HostIp": "", "HostPort": ""}]},
                published={"80/tcp": [{"HostIp": "::", "HostPort": "2"}]}),
            lambda f: f.ids.append(CONTAINER),
            lambda f: f.ids.append("bad-id"),
            lambda f: setattr(f, "changed", True),
        ]
        for mutate in mutations:
            fake = FakeDocker()
            mutate(fake)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                projection.capture(fake)
        fake = FakeDocker()
        fake.ids.append(SECOND)
        fake.records[SECOND] = deepcopy(fake.records[CONTAINER])
        fake.records[SECOND]["instance"] = SECOND
        with self.assertRaises(ValueError):
            projection.capture(fake)
        fake = FakeDocker()
        fake.networks.append(SECOND)
        fake.records[SECOND] = deepcopy(fake.records[NETWORK])
        fake.records[SECOND]["instance"] = SECOND
        with self.assertRaises(ValueError):
            projection.capture(fake)

    def test_bounds(self):
        for fn, arg in ((projection._json, b"x" * (projection.MAX_OUTPUT + 1)),
                        (projection._ids, b"x" * (projection.MAX_OUTPUT + 1)),
                        (projection._ports, {"80/tcp": [
                            {"HostIp": "0.0.0.0", "HostPort": str(i + 1)}
                            for i in range(projection.MAX_RECORDS + 1)]})):
            with self.assertRaises(ValueError):
                fn(arg)
        with patch.object(projection, "MAX_RECORDS", 1):
            record = {"published": {}, "configured": {"80/tcp": [{"HostIp": "", "HostPort": "1"}]}}
            with self.assertRaises(ValueError):
                projection._bindings(record, False)

    def test_runner_mock(self):
        child = MagicMock()
        child.__enter__.return_value = child
        child.poll.return_value = 0
        child.wait.return_value = 0
        selector = MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [1]
        with patch.object(projection.subprocess, "Popen", return_value=child) as popen, patch.object(
                projection.selectors, "DefaultSelector", return_value=selector), patch.object(
                projection.os, "read", side_effect=[b"abc", b""]):
            self.assertEqual(projection._run(["ps"], time.monotonic() + 1), b"abc")
            self.assertEqual(popen.call_args.args[0], [*projection.DOCKER, "ps"])
            self.assertNotIn("DOCKER_HOST", popen.call_args.kwargs["env"])
            self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)
        for kind in ("timeout", "large", "exit"):
            child.wait.return_value = 1 if kind == "exit" else 0
            child.poll.return_value = None if kind == "timeout" else 0
            selector.select.return_value = [] if kind == "timeout" else [1]
            data = b"x" * (projection.MAX_OUTPUT + 1) if kind == "large" else b""
            with patch.object(projection.subprocess, "Popen", return_value=child), patch.object(
                    projection.selectors, "DefaultSelector", return_value=selector), patch.object(
                    projection.os, "read", return_value=data), self.assertRaises(ValueError):
                projection._run(["ps"], time.monotonic() + 1)
        child.kill.assert_called_once()
        with self.assertRaises(ValueError):
            projection._run(["ps"], time.monotonic() - 1)

    def test_explicit_authorization(self):
        for argv, code, failure in [(["collect"], 2, False),
                                    (["collect", "--authorize-local-docker-read"], 0, False),
                                    (["collect", "--authorize-local-docker-read"], 1, True)]:
            with patch("sys.argv", argv), patch("sys.stdout", StringIO()) as out, patch.object(
                    projection, "capture", side_effect=ValueError("secret") if failure else None,
                    return_value={"schema": 1}) as capture:
                self.assertEqual(projection.main(), code)
                self.assertNotIn("secret", out.getvalue())
                self.assertEqual(capture.call_count, int(code != 2))
