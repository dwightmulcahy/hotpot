from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from scripts.audit_backend_exposure import audit, LIMIT


def fixture():
    intended = {
        "backend_published": False, "backend_host_network": False,
        "proxy_listeners": [{"address": "192.0.2.10", "port": 8121}],
        "backend_networks": ["fixture-only"], "ipv6_enabled": False,
        "ingress_routes": [{"id": "public", "kind": "cloudflare", "destination": "hotpot"},
                           {"id": "local", "kind": "lan", "destination": "hotpot"}],
        "trusted_proxy_cidrs": ["127.0.0.1/32", "::1/128"],
        "firewall_order": True,
        "credential_refs": [{"id": "collector-ref", "scope": "collector"},
                            {"id": "policy-ref", "scope": "policy"}],
    }
    probes = ["backend_healthy", "proxy_healthy", "backend_ipv4_denied", "backend_ipv6_denied", "lan_proxy_reachable",
              "public_proxy_reachable", "worker_connectivity"]
    return {"schema": 1, "snapshot": "fixture-1", "intended": intended,
            "observed": deepcopy(intended), "required_probes": probes,
            "probes": {p: {"snapshot": "fixture-1", "passed": True} for p in probes}}


class AuditTests(unittest.TestCase):
    def test_evidence_states(self):
        f = fixture()
        self.assertEqual(audit(f)["status"], "verified")
        f["probes"] = {}
        self.assertEqual(audit(f)["status"], "unverified")
        f["observed"] = {}
        self.assertEqual(audit(f)["status"], "intended")
        f["observed"]["backend_published"] = False
        self.assertEqual(audit(f)["status"], "unverified")
        f = fixture()
        f["probes"]["backend_ipv4_denied"]["snapshot"] = "old"
        self.assertEqual(audit(f)["checks"]["backend_ipv4_denied"], "unverified")
        f["probes"]["backend_ipv6_denied"]["passed"] = False
        self.assertEqual(audit(f)["status"], "failed")

    def test_security_mismatches(self):
        bad = {"backend_published": True, "backend_host_network": True,
               "proxy_listeners": [{"address": "::", "port": 8121}],
               "backend_networks": ["fixture-only", "unexpected"], "ipv6_enabled": True,
               "ingress_routes": [{"id": "public", "kind": "reverse-proxy", "destination": "backend"}],
               "trusted_proxy_cidrs": ["0.0.0.0/0"], "firewall_order": False,
               "credential_refs": [{"id": "secret-id", "scope": "admin"}]}
        for field, value in bad.items():
            with self.subTest(field=field):
                f = fixture()
                f["observed"][field] = value
                self.assertEqual(audit(f)["status"], "failed")
                self.assertNotIn("secret-id", json.dumps(audit(f)))
        f = fixture()
        f["intended"]["backend_published"] = True
        self.assertEqual(audit(f)["status"], "failed")
        f = fixture()
        f["observed"]["trusted_proxy_cidrs"] = ["0.0.0.0/1", "128.0.0.0/1"]
        f["intended"]["trusted_proxy_cidrs"] = f["observed"]["trusted_proxy_cidrs"]
        self.assertEqual(audit(f)["status"], "failed")
        f = fixture()
        f["observed"]["credential_refs"][1]["id"] = "collector-ref"
        self.assertEqual(audit(f)["status"], "failed")

    def test_bad_values(self):
        bad = [("backend_published", 1), ("proxy_listeners", "not-list"),
               ("proxy_listeners", [{"address": "::1", "port": True}]),
               ("proxy_listeners", [{"address": "::1%eth0", "port": 123}]),
               ("backend_networks", ["n", "n"]), ("backend_networks", ["/secret"]),
               ("backend_networks", [str(i) for i in range(257)]),
               ("ingress_routes", [{"id": "route", "kind": "unknown", "destination": "hotpot"}]),
               ("ingress_routes", [{"id": "route", "kind": "lan", "destination": "???"}]),
               ("credential_refs", [{"id": "ref", "scope": "arbitrary"}]),
               ("trusted_proxy_cidrs", ["127.0.0.1"]), ("trusted_proxy_cidrs", ["bad/32"])]
        for k, v in bad:
            with self.subTest(field=k, value=v):
                f = fixture()
                f["observed"][k] = v
                with self.assertRaises(ValueError):
                    audit(f)
        for k, v in [("schema", True), ("snapshot", []), ("intended", {}),
                     ("observed", {"raw_env": "secret"}), ("required_probes", ["nope"]),
                     ("required_probes", []), ("required_probes", ["backend_healthy", "proxy_healthy", "backend_ipv4_denied", "backend_ipv6_denied"]),
                     ("required_probes", ["backend_healthy", "proxy_healthy", "backend_ipv4_denied", "backend_ipv6_denied", "lan_proxy_reachable"]),
                     ("probes", {"backend_ipv4_denied": {"snapshot": "fixture-1", "passed": 1}})]:
            f = fixture()
            f[k] = v
            with self.subTest(key=k, value=v), self.assertRaises(ValueError):
                audit(f)

    def test_cli(self):
        script = Path(__file__).resolve().parents[1] / "scripts/audit_backend_exposure.py"
        def invoke(data):
            return subprocess.run([sys.executable, str(script)], input=data, capture_output=True, check=False)
        f = fixture()
        r = invoke(json.dumps(f).encode())
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["status"], "verified")
        f["observed"] = {}
        self.assertEqual(invoke(json.dumps(f).encode()).returncode, 1)
        for data in [b'{"schema":1,"schema":2}', b'{"secret":"must-not-leak"}', b'x' * (LIMIT + 1), b'[' * 2000]:
            r = invoke(data)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(json.loads(r.stdout)["status"], "invalid-input")
            self.assertEqual(r.stderr, b"")

    def test_main_streams(self):
        from io import BytesIO, StringIO, TextIOWrapper
        from unittest.mock import patch
        from scripts.audit_backend_exposure import main

        f = fixture()
        data = json.dumps(f).encode()
        for payload, code in [(data, 0), (b'{"duplicate":1,"duplicate":2}', 2),
                              (b'x' * (LIMIT + 1), 2), (b'invalid', 2)]:
            with patch('sys.stdin', TextIOWrapper(BytesIO(payload))), patch('sys.stdout', StringIO()), patch('sys.argv', ['audit']):
                self.assertEqual(main(), code)
