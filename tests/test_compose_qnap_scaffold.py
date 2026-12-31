from copy import deepcopy
import tomllib
import unittest

from scripts.compose_qnap_scaffold import generate_qnap_scaffold, validate_qnap_scaffold, TransferError
from test_compose_scaffold import BASE, specification

QNAP_SOURCE = BASE.replace("    driver: bridge\n", """    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: br-fixture
    enable_ipv6: false
    ipam:
      config:
        - subnet: 172.30.0.0/24
          gateway: 172.30.0.1
          ip_range: 172.30.0.0/26
""")


def qnap_spec():
    return specification() | {"proxy_port": 8121}


def allocation():
    return {"subnet": "172.30.0.0/24", "gateway": "172.30.0.1",
            "dynamic_pool": "172.30.0.0/26", "target": "app",
            "previous_address": "172.30.0.12", "static_address": "172.30.0.250",
            "reason": "explicit-preferred",
            "unchanged_assignments": [("worker", "172.30.0.13")]}


def models(plan):
    network = {"driver": "bridge", "enable_ipv6": False,
               "driver_opts": {"com.docker.network.bridge.name": "br-fixture"},
               "ipam": {"config": [{"subnet": "172.30.0.0/24", "gateway": "172.30.0.1",
                                    "ip_range": "172.30.0.0/26"}]}}
    binding = {"host_ip": "192.0.2.10", "published": "8121", "target": 8080,
               "protocol": "tcp", "mode": "ingress"}
    before = {"name": "fixture", "networks": {"appnet": network}, "services": {
        "app": {"image": "synthetic/app:fixture", "ports": [binding],
                "networks": {"appnet": None}, "healthcheck": {"test": ["CMD", "true"]}},
        "worker": {"image": "synthetic/app:worker", "depends_on": {"app": {}},
                   "networks": {"appnet": None}, "mem_limit": "128M"},
    }}
    after = deepcopy(before)
    backend = after["services"]["app"]
    backend.pop("ports")
    backend["networks"] = {"appnet": {"ipv4_address": "172.30.0.250"}}
    proxy = deepcopy(plan.definition)
    proxy["depends_on"]["app"]["required"] = True
    proxy.update(command=None, entrypoint=None)
    after["services"]["edge"] = proxy
    return before, after


class QnapScaffoldTests(unittest.TestCase):
    def test_source_registry_and_effective(self):
        plan = generate_qnap_scaffold(QNAP_SOURCE, qnap_spec(), allocation(), "br-fixture")
        self.assertNotIn("    ports:", plan.candidate)
        self.assertIn('        ipv4_address: "172.30.0.250"', plan.candidate)
        self.assertIn('    network_mode: "host"', plan.candidate)
        self.assertIn('"HOTPOT_BIND": "192.0.2.10"', plan.candidate)
        self.assertIn('"HOTPOT_UPSTREAM": "http://172.30.0.250:8080"', plan.candidate)
        self.assertIn("    <<: *common\n", plan.candidate)
        self.assertIn("      - fixture.env\n", plan.candidate)
        self.assertIn("  worker:\n", plan.candidate)
        registry = tomllib.loads(plan.registry)
        desired = registry["apps"][0]["deployment"]["desired"]
        self.assertEqual(desired["backend_address"], "172.30.0.250")
        self.assertEqual(desired["workers"], ["worker"])
        self.assertEqual(desired["listeners"][0]["port"], 8121)
        self.assertNotIn("cloudflare", registry["apps"][0])
        self.assertEqual(validate_qnap_scaffold(plan, *models(plan))["status"],
                         "effective-model-validated")
        self.assertTrue(plan.redacted_summary["physical_qnap_firewall_approval_required"])
        self.assertNotIn("172.30.", str(plan.redacted_summary))

    def test_allocation_boundaries(self):
        mutations = [
            {"unexpected": "secret"}, {"target": "wrong"}, {"reason": "unknown"},
            {"reason": "preserved-existing-address"}, {"pool": "wrong"},
            {"subnet": "172.30.0.1/24"}, {"subnet": "172.30.0.0"},
            {"gateway": "invalid"}, {"gateway": "172.30.0.250"}, {"previous_address": None},
            {"static_address": "172.30.0.30"}, {"static_address": "172.30.0.255"},
            {"dynamic_pool": "172.30.0.0/24"}, {"dynamic_pool": "172.31.0.0/24"},
            {"unchanged_assignments": None}, {"unchanged_assignments": ["bad"]},
            {"unchanged_assignments": [("bad owner", "172.30.0.13")]},
            {"unchanged_assignments": [("worker", "172.30.0.250")]},
            {"unchanged_assignments": [("app", "172.30.0.13")]},
            {"unchanged_assignments": [("worker", "172.30.0.13"), ("worker", "172.30.0.14")]},
            {"unchanged_assignments": [("worker", "172.30.0.13"), ("other", "172.30.0.13")]},
            {"unchanged_assignments": []},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(TransferError):
                generate_qnap_scaffold(QNAP_SOURCE, qnap_spec(), allocation() | mutation, "br-fixture")

    def test_source_boundaries(self):
        for source in [
            QNAP_SOURCE.rstrip("\n"), "---\n" + QNAP_SOURCE,
            QNAP_SOURCE.replace("  app:", "  missing:"), BASE.replace("  worker:", "  edge:"),
            QNAP_SOURCE.replace("    ports:", "    ports: &portlist"),
            QNAP_SOURCE.replace('      - "192.0.2.10:8121:8080" # preserve public bookmark', "      - target: 8080"),
            QNAP_SOURCE.replace(':8080" # preserve public bookmark',
                                ':8080" # preserve public bookmark\n      - "192.0.2.10:8122:8080"'),
            QNAP_SOURCE.replace("    networks: [appnet]", "    networks: [appnet, other]", 1),
            QNAP_SOURCE.replace("    networks: [appnet]", "    network_mode: host", 1),
            QNAP_SOURCE.replace("    networks: [appnet]", "    networks: [appnet]\n      unexpected: data", 1),
        ]:
            with self.subTest(source=source[:30]), self.assertRaises(TransferError):
                generate_qnap_scaffold(source, qnap_spec(), allocation(), "br-fixture")
        with self.assertRaises(TransferError):
            generate_qnap_scaffold(QNAP_SOURCE, qnap_spec(), allocation(), "bad bridge")
        with self.assertRaises(TransferError):
            generate_qnap_scaffold(QNAP_SOURCE, specification(), allocation(), "br-fixture")
        overlap = allocation() | {"subnet": "192.0.2.0/24", "gateway": "192.0.2.1",
                                  "dynamic_pool": "192.0.2.0/26", "previous_address": "192.0.2.12",
                                  "static_address": "192.0.2.250",
                                  "unchanged_assignments": [("worker", "192.0.2.13")]}
        with self.assertRaises(TransferError):
            generate_qnap_scaffold(QNAP_SOURCE, qnap_spec(), overlap, "br-fixture")
        # Preserve a direct attachment's explicit comment; comments attached to
        # obsolete port syntax are removed with that block.
        source = QNAP_SOURCE.replace("    networks: [appnet]", "    networks: [appnet] # retain", 1)
        source = source.replace('      - "192.0.2.10', '      # approved legacy port\n      - "192.0.2.10', 1)
        self.assertIn("    networks: # retain",
                      generate_qnap_scaffold(source, qnap_spec(), allocation(), "br-fixture").candidate)

    def test_effective_rejections(self):
        plan = generate_qnap_scaffold(QNAP_SOURCE, qnap_spec(), allocation(), "br-fixture")
        mutants = [
            lambda b, a: a.update(name="wrong"),
            lambda b, a: a["services"].pop("edge"),
            lambda b, a: a["services"]["app"].update(ports=b["services"]["app"]["ports"]),
            lambda b, a: b["services"]["app"].update(profiles=["inactive"]),
            lambda b, a: b["services"]["app"].update(networks={"appnet": {}, "other": {}}),
            lambda b, a: a["services"]["app"].update(networks={"appnet": {}}),
            lambda b, a: b["services"]["app"].update(healthcheck=None),
            lambda b, a: [m["services"].update(unexpected={"networks": {"appnet": None}}) for m in (b, a)],
            lambda b, a: b["networks"]["appnet"].update(enable_ipv6=True),
            lambda b, a: a["networks"]["appnet"].update(driver_opts={"com.docker.network.bridge.name": "other"}),
            lambda b, a: a["networks"]["appnet"].update(ipam={"driver": "other"}),
            lambda b, a: a["networks"]["appnet"]["ipam"]["config"][0].update(ip_range="172.30.0.0/25"),
            lambda b, a: a["services"]["edge"].update(network_mode="bridge"),
            lambda b, a: a["services"]["edge"].update(ports=[{"published": "8121"}]),
            lambda b, a: a["services"]["edge"].update(privileged=True),
            lambda b, a: a["services"]["worker"].update(ports=[{"published": "8121"}]),
            lambda b, a: a["services"]["worker"].update(mem_limit="256M"),
        ]
        for mutate in mutants:
            before, after = models(plan)
            mutate(before, after)
            with self.subTest(mutate=mutate), self.assertRaises(TransferError):
                validate_qnap_scaffold(plan, before, after)
        plan.definition["privileged"] = True
        with self.assertRaises(TransferError):
            validate_qnap_scaffold(plan, *models(plan))

    def test_proxy_last_service_source(self):
        # Inserting before EOF is handled even without a top-level network
        # declaration in the source (effective validation would require it).
        source = QNAP_SOURCE[:QNAP_SOURCE.index("\nnetworks:\n") + 1]
        plan = generate_qnap_scaffold(source, qnap_spec(), allocation(), "br-fixture")
        self.assertTrue(plan.candidate.endswith('    network_mode: "host"\n'))
