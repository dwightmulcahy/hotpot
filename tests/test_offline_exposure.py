from copy import deepcopy
from io import BytesIO, StringIO, TextIOWrapper
import json
import unittest
from unittest.mock import patch

from scripts import inspect_offline_exposure as fleet


def app(ident, address, port, backend):
    return {"id": ident, "proxy_listeners": [{"address": address, "port": port}],
            "backend_host_ports": [backend],
            "credential_refs": [{"id": ident + "-collector", "scope": "collector"},
                                {"id": ident + "-policy", "scope": "policy"}]}


def fixture():
    return {"schema": 1, "sockets": {
                "ipv4": "LISTEN 0 128 192.0.2.10:8121 0.0.0.0:*\n",
                "ipv6": "LISTEN 0 128 [2001:db8::10]:8122 [::]:*\n"},
            "applications": [app("fixture-a", "192.0.2.10", 8121, 8081),
                             app("fixture-b", "2001:db8::10", 8122, 8082)]}


class FleetTests(unittest.TestCase):
    def test_fixture_and_wildcards(self):
        data = fixture()
        report = fleet.inspect(data)
        self.assertEqual(report["status"], "inspected")
        self.assertNotIn("fixture", json.dumps(report))
        self.assertNotIn("verified", report["status"])
        self.assertEqual(fleet.parse_ss("LISTEN 0 20 *:8121 *:*\n", 4), {("0.0.0.0", 8121)})
        self.assertEqual(fleet.parse_ss("LISTEN 0 20 *:8121 *:*\n", 6), {("::", 8121)})
        self.assertEqual(fleet.parse_ss("LISTEN 0 20 :::8121 :::*\n", 6), {("::", 8121)})
        data["applications"][1]["proxy_listeners"][0]["port"] = 8121
        data["sockets"]["ipv6"] = "LISTEN 0 128 [2001:db8::10]:8121 [::]:*\n"
        self.assertEqual(fleet.inspect(data)["status"], "inspected")

    def test_listener_drift(self):
        for socket in ["LISTEN 0 128 0.0.0.0:8121 *:*\n",
                       "LISTEN 0 128 192.0.2.10:8121 *:*\nLISTEN 0 128 192.0.2.11:8121 *:*\n",
                       ""]:
            data = fixture()
            data["sockets"]["ipv4"] = socket
            self.assertEqual(fleet.inspect(data)["applications"][0]["proxy-listener-addresses"], "failed")
        data = fixture()
        data["sockets"]["ipv4"] += "LISTEN 0 128 127.0.0.1:8081 *:*\n"
        self.assertEqual(fleet.inspect(data)["applications"][0]["backend-host-listeners"], "failed")
        data = fixture()
        data["applications"][0]["backend_host_ports"] = [8122]
        self.assertEqual(fleet.inspect(data)["applications"][0]["backend-host-listeners"], "unverified")

    def test_missing_and_unknown(self):
        data = fixture()
        data["sockets"]["ipv6"] = None
        report = fleet.inspect(data)
        self.assertEqual(report["status"], "unverified")
        self.assertEqual(report["applications"][1]["proxy-listener-addresses"], "unverified")
        data = fixture()
        data["applications"][0]["credential_refs"] = None
        report = fleet.inspect(data)
        self.assertEqual(report["applications"][0]["fleet-credential-references"], "unverified")
        self.assertEqual(report["applications"][1]["fleet-credential-references"], "unverified")
        data = fixture()
        data["applications"][0]["proxy_listeners"] = []
        self.assertEqual(fleet.inspect(data)["applications"][0]["proxy-listener-addresses"], "unverified")
        data = fixture()
        data["applications"][0]["backend_host_ports"] = []
        self.assertEqual(fleet.inspect(data)["applications"][0]["backend-host-listeners"], "unverified")

    def test_shared_credential_references(self):
        data = fixture()
        data["applications"][1]["credential_refs"][0]["id"] = "fixture-a-collector"
        self.assertEqual(fleet.inspect(data)["status"], "failed")
        for row in fleet.inspect(data)["applications"]:
            self.assertEqual(row["fleet-credential-references"], "failed")
        data = fixture()
        data["applications"][0]["credential_refs"][0]["scope"] = "admin"
        self.assertEqual(fleet.inspect(data)["applications"][0]["fleet-credential-references"], "failed")

    def test_invalid_inputs(self):
        mutations = [
            lambda d: d.update(schema=True),
            lambda d: d["sockets"].update(ipv4=12),
            lambda d: d["sockets"].update(ipv6="LISTEN 0 1 [::]:65536 *:*"),
            lambda d: d["sockets"].update(ipv6="LISTEN 0 1 [::ffff:192.0.2.1]:80 *:*"),
            lambda d: d["sockets"].update(ipv6="LISTEN 0 1 [fe80::1%eth0]:80 *:*"),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 127.0.0.1:80 192.0.2.1:80"),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 127.0.0.1:80 *:* users:(secret)"),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 invalid *:*"),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 [::]:80 *:*"),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 127.0.0.1:80 *:*\n" * 257),
            lambda d: d["sockets"].update(ipv4="LISTEN 0 1 127.0.0.1:80 *:*\n" * 2),
            lambda d: d["applications"].clear(),
            lambda d: d["applications"][0].update(backend_host_ports="8080"),
            lambda d: d["applications"][0].update(backend_host_ports=[True]),
            lambda d: d["applications"][0].update(backend_host_ports=[1, 1]),
            lambda d: d["applications"][0].update(credential_refs=[{"id": "secret", "scope": "bad"}]),
            lambda d: d["applications"].append(deepcopy(d["applications"][0])),
            lambda d: d["applications"][1].update(proxy_listeners=d["applications"][0]["proxy_listeners"]),
            lambda d: d["applications"][0].update(environment={"PASSWORD": "secret"}),
        ]
        for mutate in mutations:
            data = fixture()
            mutate(data)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                fleet.inspect(data)

    def test_cli_redaction(self):
        data = fixture()
        text = json.dumps(data).encode()
        data["sockets"]["ipv6"] = None
        for payload, code in [(text, 0), (json.dumps(data).encode(), 1),
                              (b'{"secret":true}', 2), (b'{"x":1,"x":2}', 2),
                              (b"x" * (fleet.LIMIT + 1), 2)]:
            with patch("sys.argv", ["inspect"]), patch("sys.stdin", TextIOWrapper(BytesIO(payload))), patch(
                    "sys.stdout", StringIO()) as out:
                self.assertEqual(fleet.main(), code)
                self.assertNotIn("fixture", out.getvalue())
                self.assertNotIn("secret", out.getvalue())
