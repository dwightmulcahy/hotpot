import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import io

from hotpot_common.app_registry import parse_app_registry
from scripts.detect_deployment_drift import compare, main

REGISTRY = """schema_version = 2
[[apps]]
id = "sample"
name = "Sample"
dashboard.url = "http://example.test"
deployment.service = "proxy"
[apps.deployment.desired]
project = "sample"
backend_service = "backend"
backend_protocol = "http"
backend_port = 8080
network = "private"
backend_address = "172.22.0.250"
[[apps.deployment.desired.listeners]]
address = "192.0.2.3"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]
"""


def fixture():
    intended = {
        "backend_published": False, "backend_host_network": False,
        "proxy_listeners": [{"address": "192.0.2.3", "port": 8120}],
        "backend_networks": ["private"], "ipv6_enabled": False,
        "ingress_routes": [{"id": "sample", "kind": "lan", "destination": "hotpot"}],
        "trusted_proxy_cidrs": [], "firewall_order": True,
        "credential_refs": [{"id": "collector", "scope": "collector"},
                            {"id": "policy", "scope": "policy"}],
    }
    observed = {**copy.deepcopy(intended), "backend_address": "172.22.0.250",
                "backend_port": 8080, "running": True}
    return {"schema": 1, "captured_at": 100, "applications": [
        {"id": "sample", "intended": intended, "observed": observed}]}


class DriftTest(unittest.TestCase):
    def setUp(self):
        self.registry = parse_app_registry(REGISTRY)

    def test_matches_and_redaction(self):
        report = compare(self.registry, fixture(), now=100)
        self.assertEqual(report["applications"][0]["status"], "matched")
        self.assertEqual(report["protection"], "unverified")
        self.assertFalse(report["automatic_apply"])
        self.assertNotIn("172.22.0.250", json.dumps(report))

    def test_drift_and_unsafe_policy(self):
        doc = fixture()
        record = doc["applications"][0]
        record["observed"].update(backend_published=True, backend_address="172.22.0.249",
                                  backend_port=8081, running=False, ipv6_enabled=True)
        record["intended"]["trusted_proxy_cidrs"] = ["0.0.0.0/0"]
        record["observed"]["ingress_routes"][0]["destination"] = "backend"
        record["observed"]["credential_refs"][0]["scope"] = "admin"
        record["observed"]["firewall_order"] = False
        record["intended"]["backend_networks"] = ["alternate"]
        report = compare(self.registry, doc, now=100)["applications"][0]
        self.assertEqual(report["status"], "drift")
        findings = {item["field"]: item for item in report["findings"]}
        self.assertEqual(findings["backend_published"]["severity"], "critical")
        self.assertEqual(findings["trusted_proxy_cidrs"]["status"], "unsafe-intent")
        self.assertEqual(findings["intent"]["status"], "drift")
        self.assertEqual(findings["backend_address"]["status"], "drift")
        for field in ("ingress_routes", "credential_refs", "firewall_order"):
            self.assertEqual(findings[field]["status"], "drift")

    def test_missing_stale_unknown(self):
        doc = fixture()
        doc["applications"][0]["observed"].pop("backend_address")
        self.assertEqual(compare(self.registry, doc, now=100)["applications"][0]["status"], "unknown")
        self.assertEqual(compare(self.registry, doc, now=401)["evidence"], "stale")
        doc["applications"][0]["id"] = "different"
        report = compare(self.registry, doc, now=100)
        self.assertEqual(report["unregistered_count"], 1)
        self.assertEqual(report["applications"][0]["status"], "unknown")
        legacy = parse_app_registry('[[apps]]\nid="sample"\ndashboard.url="http://example.test"')
        self.assertEqual(compare(legacy, fixture(), now=100)["applications"][0]["status"], "unknown")

    def test_reject_invalid_inputs(self):
        for key, value in (("backend_address", "fe80::1%eth0"), ("backend_port", True),
                           ("running", "true"), ("raw_env", "secret")):
            doc = fixture()
            doc["applications"][0]["observed"][key] = value
            with self.assertRaises(ValueError):
                compare(self.registry, doc, now=100)
        for key, value in (("schema", True), ("captured_at", 101), ("applications", {})):
            doc = fixture()
            doc[key] = value
            with self.assertRaises(ValueError):
                compare(self.registry, doc, now=100)
        doc = fixture()
        doc["applications"].append(doc["applications"][0])
        with self.assertRaises(ValueError):
            compare(self.registry, doc, now=100)

    def test_cli(self):
        for raw, status in ((json.dumps({"registry": REGISTRY, "evidence": fixture()}).encode(), 0),
                            (b'{"registry":"secret"}', 2),
                            (b"x" * (256 * 1024 + 1), 2)):
            with patch("sys.argv", ["drift"]), patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(raw))), patch("sys.stdout", io.StringIO()) as out, patch("time.time", return_value=100):
                self.assertEqual(main(), status)
                self.assertNotIn("secret", out.getvalue())
        doc = fixture()
        doc["applications"] = []
        with patch("sys.argv", ["drift"]), patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps({"registry": REGISTRY, "evidence": doc}).encode()))), patch("sys.stdout", io.StringIO()), patch("time.time", return_value=100):
            self.assertEqual(main(), 1)
