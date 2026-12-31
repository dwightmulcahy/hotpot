import copy
from dataclasses import replace
import unittest

from scripts.compose_split_scaffold import generate_split, validate_split, TransferError
from test_compose_scaffold import specification as lan_spec


SOURCE = """name: fixture-project
x-worker: &worker
  image: example.invalid/worker
  read_only: true
services:
  backend:
    image: example.invalid/app
    ports:
      - "192.168.27.2:8120:3000"
    healthcheck:
      test: ["CMD", "true"]
    networks: [backnet]
  worker:
    <<: *worker
    depends_on: [backend]
    networks: [backnet]
networks:
  backnet:
    driver: bridge
    internal: false
    ipam:
      config:
        - subnet: 172.29.0.0/24
          ip_range: 172.29.0.128/25
"""


def specification(mode="mixed"):
    app = lan_spec() | {
        "project": "fixture-project", "backend": "backend", "proxy": "lan-core",
        "network": "backnet", "instance_id": "lan-app", "backend_port": 3000,
        "proxy_port": 8080, "workers": ["worker"], "lan_cidrs": ["192.168.27.0/24"],
        "registry_host_file": "/fixture/config/apps.toml",
        "collector_host_file": "/fixture/lan/collector", "policy_host_file": "/fixture/lan/policy",
        "data_host_dir": "/fixture/lan/data",
    }
    return {
        "app": app, "mode": mode, "public_ingress": "explicitly-approved",
        "hostname": "app.example.invalid", "zone_id": "a"*32,
        "tunnel_id": "12345678-1234-1234-1234-123456789abc",
        "backend_subnet": "172.29.0.0/24", "lan_bind": "172.29.0.10" if mode == "mixed" else None,
        "tunnel_network": "tunnelfront", "tunnel_subnet": "172.30.0.0/24",
        "tunnel_scope": "dedicated-application-reviewed",
        "trusted_bind": "172.30.0.11", "relay_bind": "172.30.0.10",
        "trusted": {"proxy": "trusted-core", "instance_id": "trusted-app",
                    "collector_host_file": "/fixture/trusted/collector",
                    "policy_host_file": "/fixture/trusted/policy",
                    "data_host_dir": "/fixture/trusted/data"},
        "relay": {"service": "cloudflared", "image": "cloudflare/cloudflared:2026.7.1@sha256:"+"e"*64,
                  "token_host_file": "/fixture/relay/token"},
    }


def port(target):
    return {"host_ip": "192.168.27.2", "published": "8120", "target": target, "protocol": "tcp"}


def models(plan):
    before = {"name": "fixture-project", "services": {
        "backend": {"image": "example.invalid/app", "ports": [port(3000)],
                    "healthcheck": {"test": ["CMD", "true"]}, "networks": {"backnet": {}}},
        "worker": {"image": "example.invalid/worker", "read_only": True,
                   "depends_on": {"backend": {"condition": "service_started"}}, "networks": {"backnet": {}}}},
        "networks": {"backnet": {"driver": "bridge", "internal": False,
            "ipam": {"config": [{"subnet": "172.29.0.0/24", "ip_range": "172.29.0.128/25"}]}}}}
    after = copy.deepcopy(before)
    after["services"]["backend"].pop("ports")
    after["services"].update(copy.deepcopy(plan.definitions))
    after["networks"]["tunnelfront"] = {"driver": "bridge", "ipam": {"config": [{"subnet": "172.30.0.0/24"}]}}
    if plan.spec["mode"] == "mixed":
        after["services"]["lan-core"]["ports"] = [port(8080)]
    return before, after


class TestSplitDraft(unittest.TestCase):
    def test_mixed_and_tunnel_only(self):
        for mode in ("mixed", "tunnel-only"):
            with self.subTest(mode=mode):
                plan = generate_split(SOURCE, specification(mode))
                before, after = models(plan)
                self.assertNotIn('192.168.27.2:8120:3000', plan.candidate)
                self.assertEqual('192.168.27.2:8120:8080' in plan.candidate, mode == "mixed")
                self.assertIn('<<: *worker', plan.candidate)
                self.assertEqual(plan.origin["origin"], "http://172.30.0.11:8080")
                result = validate_split(plan, before, after)
                self.assertEqual(result["lan_bookmark_preserved"], mode == "mixed")
                self.assertEqual(result["status"], "effective-model-validated-not-deployed")
                self.assertNotIn("172.30.0.11", str(result))

    def test_spec_rejections(self):
        edits = [
            {"extra": True}, {"mode": "lan-only"}, {"public_ingress": "disabled"},
            {"tunnel_scope": "shared"}, {"hostname": "*.example.invalid"}, {"zone_id": "bad"}, {"tunnel_id": "bad"},
            {"trusted": {}}, {"relay": {}}, {"backend_subnet": "172.29.0.1/24"},
            {"backend_subnet": "100.64.0.0/24"},
            {"tunnel_network": "backnet"}, {"lan_bind": "172.29.0.1"},
            {"trusted_bind": "172.30.0.10"}, {"relay_bind": "8.8.8.8"},
            {"tunnel_subnet": "172.29.0.0/24"},
        ]
        original = specification()
        edits += [{"trusted": original["trusted"] | {"proxy": "backend"}},
                  {"relay": original["relay"] | {"image": "tag"}},
                  {"relay": original["relay"] | {"image": "cloudflare/cloudflared:2025.3.0@sha256:"+"e"*64}},
                  {"relay": original["relay"] | {"token_host_file": "/fixture/../token"}},
                  {"relay": original["relay"] | {"token_host_file": "/fixture/lan/data/token"}}]
        for edit in edits:
            with self.subTest(edit=edit):
                with self.assertRaises(TransferError):
                    generate_split(SOURCE, original | edit)
        with self.assertRaises(TransferError):
            generate_split(SOURCE, specification("tunnel-only") | {"lan_bind": "172.29.0.10"})

    def test_source_rejections(self):
        for source in (None, SOURCE[:-1], SOURCE.replace("  worker:", "  lan-core:"),
                       SOURCE.replace("networks:\n  backnet:", "networks: {backnet: {}}\n#  backnet:"),
                       SOURCE.replace('      - "192.168.27.2:8120:3000"', '      - "192.168.27.2:8120:3000"\n      - "192.168.27.2:8121:3000"')):
            with self.assertRaises(TransferError):
                generate_split(source, specification())

    def test_model_rejections(self):
        plan = generate_split(SOURCE, specification())
        tweaks = [
            lambda a,b: b.update(name="wrong"),
            lambda a,b: b["services"]["backend"].update(ports=[port(3000)]),
            lambda a,b: a["services"]["backend"].update(healthcheck={"disable": True}),
            lambda a,b: a["networks"]["backnet"].update(external=True),
            lambda a,b: a["networks"]["backnet"].update(internal=True),
            lambda a,b: a["networks"]["backnet"]["ipam"].update(config=[]),
            lambda a,b: a["networks"]["backnet"]["ipam"].update(driver="custom"),
            lambda a,b: a["networks"]["backnet"]["ipam"]["config"][0].update(aux_addresses={}),
            lambda a,b: a["networks"]["backnet"]["ipam"]["config"][0].update(gateway="172.29.0.2"),
            lambda a,b: a["networks"]["backnet"]["ipam"]["config"][0].update(ip_range="172.29.0.0/25"),
            lambda a,b: a["networks"].update(tunnelfront={}),
            lambda a,b: b["networks"]["tunnelfront"].update(internal=True),
            lambda a,b: a["services"]["worker"]["networks"].update(extra={}),
            lambda a,b: a["services"]["worker"]["networks"]["backnet"].update(ipv4_address="172.29.0.10"),
            lambda a,b: a["services"]["worker"].update(ports=[port(8120)]),
            lambda a,b: a["services"]["worker"].update(network_mode="host"),
            lambda a,b: a["services"]["worker"].update(networks={}, depends_on={}),
            lambda a,b: b["services"]["lan-core"].update(ports=[port(9999)]),
            lambda a,b: b["services"]["lan-core"].update(ports=[]),
            lambda a,b: b["services"]["trusted-core"].update(ports=[port(8080)]),
            lambda a,b: b["services"]["trusted-core"].update(privileged=True),
            lambda a,b: b["services"]["trusted-core"]["depends_on"]["backend"].update(required=False),
            lambda a,b: b["services"]["worker"].update(read_only=False),
        ]
        for tweak in tweaks:
            a,b = models(plan)
            tweak(a,b)
            with self.assertRaises(TransferError):
                validate_split(plan,a,b)
        for modified in (replace(plan, origin={}), replace(plan, registry=""), replace(plan, definitions={})):
            with self.assertRaises(TransferError):
                validate_split(modified,*models(plan))

    def test_network_overlap_and_parser_defaults(self):
        plan=generate_split(SOURCE,specification())
        a,b=models(plan)
        row={"driver":"bridge","ipam":{"config":[{"subnet":"172.30.0.0/25"}]}}
        a["networks"]["other"]=row
        b["networks"]["other"]=copy.deepcopy(row)
        with self.assertRaises(TransferError):
            validate_split(plan,a,b)
        a,b=models(plan)
        a["networks"]["unknown"]={}
        with self.assertRaises(TransferError):
            validate_split(plan,a,b)
        a,b=models(plan)
        a["networks"]["other"]={"driver":"bridge","ipam":{"config":[{"subnet":"172.31.0.0/24"}]}}
        b["networks"]["other"]=copy.deepcopy(a["networks"]["other"])
        b["services"]["lan-core"].update(command=None, entrypoint=None)
        b["services"]["lan-core"]["depends_on"]["backend"].update(required=True,restart=False)
        self.assertTrue(validate_split(plan,a,b)["backend_publication_removed"])

if __name__ == "__main__":
    unittest.main()
