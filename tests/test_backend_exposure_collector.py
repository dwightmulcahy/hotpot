from copy import deepcopy
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts.collect_backend_exposure import collect, main, LIMIT
from test_backend_exposure_audit import fixture


def snapshot():
    audit = fixture()
    services = [
        {"project": "apps", "service": "web", "network_mode": "bridge",
         "networks": ["fixture-only"], "published": [], "dependencies": []},
        {"project": "edge", "service": "hotpot", "network_mode": "host",
         "networks": [], "published": [], "dependencies": []},
        {"project": "apps", "service": "worker", "network_mode": "bridge",
         "networks": ["fixture-only"], "published": [], "dependencies": []},
    ]
    runtime = [{k: deepcopy(v) for k, v in s.items() if k != "dependencies"} |
               {"instance": f"fixture-instance-{i}", "running": True}
               for i, s in enumerate(services)]
    intended = audit["intended"]
    return {"schema": 1, "capture_id": "fixture-capture",
            "application": {"backend": {"project": "apps", "service": "web"},
                            "proxy": {"project": "edge", "service": "hotpot"}},
            "policy": {"intended": intended, "required_probes": [
                p for p in audit["required_probes"] if p != "worker_connectivity"]},
            "compose": services, "runtime": runtime,
            "networks": [{"id": "fixture-only", "ipv6": False}],
            "observations": {k: deepcopy(v) for k, v in intended.items() if k in (
                "proxy_listeners", "ingress_routes", "trusted_proxy_cidrs", "firewall_order",
                "credential_refs")},
            "probes": {}}


def verified(data):
    report = collect(data)
    data["probes"] = {key: {"snapshot": report["snapshot"], "passed": True}
                      for key, status in report["checks"].items()
                      if status == "unverified" and key in (
                          "backend_healthy", "proxy_healthy", "backend_ipv4_denied",
                          "backend_ipv6_denied", "lan_proxy_reachable",
                          "public_proxy_reachable", "worker_connectivity")}
    return collect(data)


class CollectorTests(unittest.TestCase):
    def test_receipts_and_capture_identity(self):
        data = snapshot()
        report = collect(data)
        self.assertEqual(report["status"], "unverified")
        self.assertEqual(report["checks"]["worker_connectivity"], "unverified")
        self.assertEqual(report["checks"]["backend-port-published"], "inspected")
        self.assertEqual(verified(data)["status"], "verified")
        # Container recreation changes the digest even with identical topology.
        data["runtime"][0]["instance"] = "fixture-instance-new"
        self.assertEqual(collect(data)["status"], "unverified")
        self.assertEqual(collect(data)["checks"]["backend_ipv4_denied"], "unverified")
        self.assertEqual(verified(data)["status"], "verified")
        data["capture_id"] = "another"
        self.assertEqual(collect(data)["status"], "unverified")

    def test_drift_and_failed_checks(self):
        mutations = [
            lambda d: d["runtime"][0]["published"].append({"address": "0.0.0.0", "port": 8080}),
            lambda d: d["compose"][0]["published"].append({"address": "::", "port": 8080}),
            lambda d: d["runtime"][0].update(network_mode="host"),
            lambda d: d["runtime"][0].update(networks=["fixture-only", "extra"]),
            lambda d: d["networks"][0].update(ipv6=True),
            lambda d: d["runtime"][2].update(running=False),
            lambda d: d["runtime"][1]["published"].append({"address": "::", "port": 8121}),
            lambda d: d["runtime"][0].update(network_mode="none", networks=[]),
            lambda d: d["runtime"][0].update(network_mode="shared"),
        ]
        for mutate in mutations:
            data = snapshot()
            mutate(data)
            with self.subTest(mutation=mutate):
                self.assertEqual(collect(data)["status"], "failed")

    def test_missing_and_unknown_evidence(self):
        for change in (
                lambda d: d["runtime"].pop(0),
                lambda d: d["compose"].pop(0),
                lambda d: d["networks"].clear(),
                lambda d: d["observations"].pop("proxy_listeners"),
                lambda d: d["runtime"].pop(2),
                lambda d: d["compose"].pop(2)):
            data = snapshot()
            change(data)
            self.assertNotEqual(verified(data)["status"], "verified")
        data = snapshot()
        data["runtime"][1]["network_mode"] = "unknown"
        data["compose"][1]["network_mode"] = "unknown"
        self.assertEqual(verified(data)["status"], "unverified")

    def test_cross_project_dependency(self):
        data = snapshot()
        data["compose"][2]["project"] = "other"
        data["runtime"][2]["project"] = "other"
        data["compose"][2]["networks"] = []
        data["runtime"][2]["networks"] = []
        data["compose"][2]["dependencies"] = [data["application"]["backend"]]
        report = collect(data)
        self.assertEqual(report["checks"]["worker_connectivity"], "unverified")
        self.assertEqual(verified(data)["status"], "verified")
        data["compose"][0]["dependencies"] = [{"project": "unseen", "service": "db"}]
        self.assertEqual(verified(data)["status"], "unverified")

    def test_reject_unprojected_and_ambiguous_input(self):
        mutations = [
            lambda d: d.update(schema=True),
            lambda d: d.update(runtime={}),
            lambda d: d["runtime"][0].update(Config={"Env": ["SECRET=do-not-include"]}),
            lambda d: d["compose"][0].update(environment={"PASSWORD": "do-not-include"}),
            lambda d: d["observations"].update(secret="do-not-include"),
            lambda d: d["application"].update(proxy=d["application"]["backend"]),
            lambda d: d["runtime"].append(deepcopy(d["runtime"][0])),
            lambda d: d["runtime"][1].update(instance=d["runtime"][0]["instance"]),
            lambda d: d["compose"][0].update(network_mode="unexpected"),
            lambda d: d["compose"][0].update(dependencies=[d["application"]["proxy"]] * 2),
            lambda d: d["networks"].append(deepcopy(d["networks"][0])),
            lambda d: d["policy"].update(required_probes=None),
        ]
        for mutate in mutations:
            data = snapshot()
            mutate(data)
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                collect(data)

    def test_cli_and_redaction(self):
        script = Path(__file__).resolve().parents[1] / "scripts/collect_backend_exposure.py"
        data = snapshot()
        verified(data)
        for payload, code in [(json.dumps(data).encode(), 0),
                              (b'{"x":1,"x":2}', 2), (b'["secret"]', 2),
                              (b'x' * (LIMIT + 1), 2)]:
            result = subprocess.run([sys.executable, str(script)], input=payload,
                                    capture_output=True, check=False)
            self.assertEqual(result.returncode, code)
            self.assertNotIn(b"fixture-instance", result.stdout)
            self.assertNotIn(b"secret", result.stdout)
            self.assertEqual(result.stderr, b"")
            with patch("sys.argv", ["collect"]), patch("sys.stdin", TextIOWrapper(BytesIO(payload))), patch("sys.stdout", StringIO()):
                self.assertEqual(main(), code)
        data["probes"] = {}
        with patch("sys.argv", ["collect"]), patch("sys.stdin", TextIOWrapper(BytesIO(json.dumps(data).encode()))), patch("sys.stdout", StringIO()):
            self.assertEqual(main(), 1)
