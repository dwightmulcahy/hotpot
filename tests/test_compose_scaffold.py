from copy import deepcopy
import tomllib
import unittest

from scripts.compose_scaffold import generate_scaffold, validate_scaffold, TransferError
from test_compose_port_transfer import SOURCE, normalized

BASE = SOURCE[:SOURCE.index("  edge:\n")] + SOURCE[SOURCE.index("\nnetworks:\n") + 1:]
BASE = BASE.replace("    networks: [appnet]\n  worker:",
                    '    healthcheck:\n      test: ["CMD", "true"]\n    networks: [appnet]\n  worker:', 1)


def specification():
    return {"profile": "lan-only", "public_ingress": "disabled", "project": "fixture",
            "backend": "app", "proxy": "edge", "instance_id": "fixture-app",
            "display_name": "Fixture App", "profiles": ["generic"],
            "backend_protocol": "http", "backend_port": 8080, "proxy_port": 18081,
            "network": "appnet", "workers": ["worker"], "lan_cidrs": ["192.0.2.0/24"],
            "health_path": "/health", "image": "synthetic/hotpot@sha256:" + "a" * 64,
            "uid": 10001, "gid": 10001,
            "registry_host_file": "/synthetic/config/apps.toml",
            "collector_host_file": "/synthetic/secrets/fixture/collector",
            "policy_host_file": "/synthetic/secrets/fixture/policy",
            "data_host_dir": "/synthetic/data/fixture"}


def effective_models(plan):
    original, _ = normalized()
    original["services"].pop("edge")
    original["services"]["app"]["healthcheck"] = {"test": ["CMD", "true"]}
    staged = deepcopy(original)
    proxy = deepcopy(plan.definition)
    proxy["networks"] = {"appnet": None}
    proxy["depends_on"]["app"]["required"] = True
    proxy["volumes"][-1].pop("read_only")
    proxy.update(command=None, entrypoint=None)
    staged["services"]["edge"] = proxy
    after = deepcopy(staged)
    binding = after["services"]["app"].pop("ports")[0]
    after["services"]["edge"]["ports"] = [binding | {"target": 18081}]
    return original, staged, after


class ScaffoldTests(unittest.TestCase):
    def test_candidate_and_registry(self):
        plan = generate_scaffold(BASE, specification())
        self.assertIn('    <<: *common\n', plan.candidate)
        self.assertIn('      - fixture.env\n', plan.candidate)
        self.assertIn("  worker:\n", plan.candidate)
        self.assertIn('"192.0.2.10:8121:18081"', plan.candidate)
        self.assertNotIn('"192.0.2.10:8121:8080"', plan.candidate)
        self.assertIn('"HOTPOT_CLIENT_IP_MODE": "direct"', plan.candidate)
        self.assertIn('"HOTPOT_TRUSTED_PROXY_CIDRS": ""', plan.candidate)
        self.assertNotIn("HOTPOT_ADMIN_TOKEN", plan.candidate)
        self.assertEqual(plan.redacted_summary["public_ingress"], "disabled")
        self.assertTrue(plan.redacted_summary["operator_firewall_approval_required"])
        registry = tomllib.loads(plan.registry)
        self.assertEqual(registry["schema_version"], 2)
        app = registry["apps"][0]
        self.assertEqual(app["credentials"]["collector_token_file"],
                         "/run/secrets/fixture-app/collector_token")
        self.assertEqual(app["deployment"]["desired"]["workers"], ["worker"])
        self.assertEqual(app["deployment"]["desired"]["listeners"], [{
            "address": "192.0.2.10", "port": 8121, "ingress": "lan",
            "cidrs": ["192.0.2.0/24"]}])
        self.assertNotIn("cloudflare", app)
        models = effective_models(plan)
        self.assertEqual(validate_scaffold(plan, *models)["status"], "effective-model-validated")
        self.assertNotIn("synthetic", str(validate_scaffold(plan, *models)))

    def test_explicit_profile_and_spec_boundaries(self):
        mutations = [
            {"public_ingress": "enabled"}, {"profile": "mixed"}, {"profile": "tunnel-only"},
            {"unexpected": "secret"}, {"backend": "edge"}, {"project": "UPPER"},
            {"instance_id": "BAD"}, {"display_name": "  "}, {"backend_protocol": "tcp"},
            {"backend_port": False}, {"uid": 0}, {"gid": True}, {"image": "hotpot:latest"},
            {"profiles": []}, {"workers": ["edge"]}, {"workers": ["worker", "worker"]},
            {"workers": "worker"}, {"health_path": "/../"}, {"health_path": "/?query"},
            {"policy_host_file": "/synthetic/secrets/fixture/collector"},
            {"registry_host_file": "../outside"}, {"registry_host_file": "/a/../outside"},
            {"data_host_dir": "/synthetic/secrets"}, {"registry_host_file": "/path/./bad"},
            {"lan_cidrs": []}, {"lan_cidrs": ["0.0.0.0/0"]},
            {"lan_cidrs": ["192.0.2.10/24"]}, {"lan_cidrs": ["2001:db8::/64"]},
            {"lan_cidrs": ["198.51.100.0/24"]}, {"lan_cidrs": ["192.0.2.0/24"] * 2},
            {"lan_cidrs": ["invalid"]},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(TransferError):
                generate_scaffold(BASE, specification() | mutation)
        for source in [BASE.rstrip("\n"), BASE.replace("192.0.2.10", "127.0.0.1"),
                       BASE.replace("192.0.2.10", "8.8.8.8"),
                       BASE.replace("192.0.2.10", "[2001:db8::10]"),
                       BASE.replace("  app:", "  missing:"), SOURCE,
                       BASE.replace(':8080" # preserve public bookmark',
                                    ':8080" # preserve public bookmark\n      - "192.0.2.10:8122:8080"')]:
            with self.assertRaises(TransferError):
                generate_scaffold(source, specification())

    def test_effective_drift_and_mounts(self):
        plan = generate_scaffold(BASE, specification())
        mutations = [
            lambda b, s, a: a.update(name="wrong"),
            lambda b, s, a: b["services"].update(edge={}),
            lambda b, s, a: s["services"].pop("edge"),
            lambda b, s, a: s["services"]["worker"].update(memory="changed"),
            lambda b, s, a: [m["services"]["app"].pop("healthcheck") for m in (b, s, a)],
            lambda b, s, a: [m["services"]["app"].update(networks={}) for m in (b, s, a)],
            lambda b, s, a: [m["services"].update(unknown={"networks": {"appnet": None}}) for m in (b, s, a)],
            lambda b, s, a: s["services"]["edge"].update(privileged=True),
            lambda b, s, a: s["services"]["edge"].update(command=[]),
            lambda b, s, a: s["services"]["edge"].update(entrypoint="bad"),
            lambda b, s, a: s["services"]["edge"].update(read_only=False),
            lambda b, s, a: s["services"]["edge"].update(networks={}),
            lambda b, s, a: s["services"]["edge"].update(depends_on={}),
            lambda b, s, a: s["services"]["edge"]["depends_on"]["app"].update(condition="service_started"),
            lambda b, s, a: s["services"]["edge"].update(volumes=[]),
            lambda b, s, a: s["services"]["edge"]["volumes"][0].update(extra="secret"),
            lambda b, s, a: s["services"]["edge"]["volumes"][0].update(read_only=False),
            lambda b, s, a: a["services"]["app"].update(ports=b["services"]["app"]["ports"]),
        ]
        for mutate in mutations:
            models = effective_models(plan)
            mutate(*models)
            with self.subTest(mutate=mutate), self.assertRaises(TransferError):
                validate_scaffold(plan, *models)
        plan.definition["privileged"] = True
        with self.assertRaises(TransferError):
            validate_scaffold(plan, *effective_models(plan))
