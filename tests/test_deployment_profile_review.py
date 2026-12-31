import copy
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from hotpot_common.app_registry import parse_app_registry
from scripts.review_deployment_profile import main, review
from scripts.compose_split_scaffold import generate_split
from test_compose_split_scaffold import SOURCE as SPLIT_SOURCE, specification as split_spec

LAN = """schema_version = 2
[[apps]]
id = "sample"
dashboard.url = "http://example.test"
deployment.service = "proxy"
[apps.deployment.desired]
project = "sample"
backend_service = "backend"
backend_protocol = "http"
backend_port = 8080
network = "private"
workers = ["worker"]
[[apps.deployment.desired.listeners]]
address = "192.0.2.3"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]
"""
TRUSTED = """[[apps.deployment.desired.listeners]]
address = "127.0.0.1"
port = 8121
ingress = "trusted-proxy"
[apps.cloudflare]
zone_id = "sample"
hosts = ["service.example.test"]
"""


def fixture(ingress="lan-only", architecture="standard-compose", profile=None):
    lan = ingress != "tunnel-only"
    public = ingress != "lan-only"
    registry = LAN
    if not lan:
        registry = registry.split("[[apps.deployment.desired.listeners]]")[0]
    if public:
        registry = registry.replace('workers = ["worker"]', 'workers = ["worker"]\ntunnel_id = "tunnel"') + TRUSTED
    allocation = None
    if architecture == "qnap-host":
        registry = registry.replace('network = "private"', 'network = "private"\nbackend_address = "172.25.0.250"')
        allocation = {"driver": "bridge", "ipv6_enabled": False, "subnets": ["172.25.0.0/24"],
                      "gateway": "172.25.0.1", "dynamic_pool": "172.25.0.0/25",
                      "assignments": {"backend": "172.25.0.2", "worker": "172.25.0.3"},
                      "other_networks": ["192.0.2.0/24"], "reserved_addresses": [],
                      "target": "backend", "new_target": False, "preferred": "172.25.0.250"}
    listeners, routes, frontends, bookmarks, trusted = [], [], [], [], []
    if lan:
        endpoint = {"address": "192.0.2.3", "port": 8120}
        listeners.append(endpoint)
        bookmarks.append(endpoint)
        routes.append({"id": "lan", "kind": "lan", "destination": "hotpot"})
        frontends.append({"listener": endpoint, "core": "proxy", "mode": "direct", "trusted_cidrs": []})
    if public:
        endpoint = {"address": "127.0.0.1", "port": 8121}
        listeners.append(endpoint)
        routes.append({"id": "public", "kind": "cloudflare", "destination": "hotpot"})
        trusted = ["127.0.0.1/32"]
        frontends.append({"listener": endpoint, "core": "proxy-public", "mode": "cloudflare",
                          "trusted_cidrs": trusted})
    return registry, {"schema": 1, "app": "sample", "profile": profile or ingress,
                      "architecture": architecture, "ingress": ingress, "public_opt_in": public,
                      "bookmarks": bookmarks, "frontends": frontends,
                      "workers": [{"service": "worker", "networks": ["private"]}],
                      "allocation": allocation,
                      "policy": {"backend_published": False, "backend_host_network": False,
                                 "proxy_listeners": listeners, "backend_networks": ["private"],
                                 "ipv6_enabled": False, "ingress_routes": routes,
                                 "trusted_proxy_cidrs": trusted, "firewall_order": True,
                                 "credential_refs": [{"id": "reader", "scope": "collector"},
                                                     {"id": "writer", "scope": "policy"}]}}


class ProfileReviewTest(unittest.TestCase):
    def evaluate(self, r, p):
        return review(parse_app_registry(r), p)

    def test_five_named_profiles(self):
        for arch, ingress, name, expected in (
            ("standard-compose", "lan-only", "standard-compose", "review-ready"),
            ("qnap-host", "lan-only", "qnap-host", "review-ready"),
            ("standard-compose", "lan-only", "lan-only", "review-ready"),
            ("standard-compose", "tunnel-only", "tunnel-only", "unsupported-profile"),
            ("qnap-host", "mixed-ingress", "mixed-ingress", "unsupported-profile"),
        ):
            r, p = fixture(ingress, arch, name)
            report = self.evaluate(r, p)
            self.assertEqual(report["status"], expected)
            self.assertEqual(report["findings"], [])
            self.assertFalse(report["automatic_apply"])
            self.assertEqual(report["protection"], "unverified")
            self.assertNotIn("172.25.0.250", json.dumps(report))

    def test_actual_split_generator_registry_is_draft_review_only(self):
        for mode in ("mixed", "tunnel-only"):
            draft = generate_split(SPLIT_SOURCE, split_spec(mode))
            registry = parse_app_registry(draft.registry)
            app = registry.apps[0]
            desired = app.desired
            listeners = [{"address": item.address, "port": item.port} for item in desired.listeners]
            cores = {(core.listener_address, core.listener_port): core.instance_id
                     for core in desired.ingress_cores}
            trusted = [item.trusted_peer for item in desired.listeners if item.ingress == "trusted-proxy"]
            p = {"schema": 1, "app": app.instance_id,
                 "profile": "mixed-ingress" if mode == "mixed" else mode,
                 "architecture": "standard-compose", "ingress": "mixed-ingress" if mode == "mixed" else mode,
                 "public_opt_in": True, "public_scope": "dedicated-application-reviewed",
                 "retire_lan_bookmarks": mode == "tunnel-only",
                 "bookmarks": [{"address": "192.168.27.2", "port": 8120}],
                 "frontends": [{"listener": endpoint, "core": cores[(item.address, item.port)],
                                "mode": "cloudflare" if item.trusted_peer else "direct",
                                "trusted_cidrs": [item.trusted_peer] if item.trusted_peer else []}
                               for item, endpoint in zip(desired.listeners, listeners)],
                 "workers": [{"service": "worker", "networks": [desired.network]}], "allocation": None,
                 "policy": {"backend_published": False, "backend_host_network": False,
                            "proxy_listeners": listeners, "backend_networks": [desired.network],
                            "ipv6_enabled": False, "trusted_proxy_cidrs": trusted, "firewall_order": True,
                            "ingress_routes": [{"id": item.ingress,
                                "kind": "cloudflare" if item.trusted_peer else "lan", "destination": "hotpot"}
                                for item in desired.listeners],
                            "credential_refs": [{"id": "reader", "scope": "collector"},
                                                {"id": "writer", "scope": "policy"}]}}
            report = review(registry, p)
            self.assertEqual(report["status"], "draft-review-ready")
            self.assertTrue(report["public_generator_available"])
            self.assertFalse(report["generator_verified"])
            self.assertFalse(report["automatic_apply"])
            self.assertFalse(report["findings"])
            self.assertEqual(report["protection"], "unverified")
            p.pop("public_scope")
            self.assertIn("dedicated-public-tunnel-review-required", review(registry, p)["findings"])
            p["public_scope"] = "dedicated-application-reviewed"
            p["frontends"][-1]["core"] = "wrong"
            self.assertIn("frontend-identity-does-not-match-registry", review(registry, p)["findings"])
            p["frontends"][-1]["core"] = cores[(p["frontends"][-1]["listener"]["address"],
                                               p["frontends"][-1]["listener"]["port"])]
            if mode == "tunnel-only":
                p["retire_lan_bookmarks"] = False
                self.assertIn("explicit-lan-retirement-required", review(registry, p)["findings"])
                self.assertIn("existing-lan-bookmark-not-preserved", review(registry, p)["findings"])

    def test_ipv6_is_review_only(self):
        r, p = fixture()
        p["policy"]["ipv6_enabled"] = True
        self.assertEqual(self.evaluate(r, p)["status"], "unsupported-profile")
        r, p = fixture()
        r = r.replace("192.0.2.3", "2001:db8::3").replace("192.0.2.0/24", "2001:db8::/64")
        for endpoint in (p["bookmarks"][0], p["frontends"][0]["listener"], p["policy"]["proxy_listeners"][0]):
            endpoint["address"] = "2001:db8::3"
        self.assertEqual(self.evaluate(r, p)["status"], "unsupported-profile")

    def test_public_and_bookmark_safety(self):
        r, p = fixture("mixed-ingress")
        p["public_opt_in"] = False
        p["bookmarks"] = [{"address": "192.0.2.3", "port": 8000}]
        p["frontends"][0]["trusted_cidrs"] = ["127.0.0.1/32"]
        p["frontends"][1]["trusted_cidrs"] = ["127.0.0.0/8"]
        p["policy"]["ingress_routes"].append({"id": "bypass", "kind": "other", "destination": "backend"})
        p["policy"]["backend_published"] = True
        report = self.evaluate(r, p)
        self.assertEqual(report["status"], "needs-review")
        self.assertEqual(set(report["findings"]), {"public-ingress-not-explicitly-authorized",
            "existing-lan-bookmark-not-preserved", "direct-frontend-must-not-trust-forwarded-identity",
            "trusted-frontend-needs-exact-local-peer", "frontend-trust-does-not-match-policy",
            "unsafe-policy", "unexpected-ingress-route"})
        r, p = fixture("mixed-ingress")
        p["frontends"][1]["core"] = "proxy"
        with self.assertRaises(ValueError):
            self.evaluate(r, p)

    def test_registry_workers_allocator(self):
        r, p = fixture("lan-only", "qnap-host")
        p["workers"] = [{"service": "worker", "networks": ["different"]}]
        p["policy"]["backend_networks"] = ["different"]
        p["allocation"]["preferred"] = "172.25.0.249"
        p["frontends"] = []
        report = self.evaluate(r, p)
        self.assertEqual(set(report["findings"]), {"worker-network-intent-not-preserved",
            "policy-and-registry-topology-disagree", "allocation-does-not-match-reviewed-backend-or-workers",
            "missing-or-extra-frontend"})
        r, p = fixture("lan-only", "qnap-host")
        p["allocation"] = None
        self.assertIn("static-address-review-required", self.evaluate(r, p)["findings"])
        r, p = fixture()
        p["app"] = "unknown"
        self.assertEqual(self.evaluate(r, p)["findings"], ["missing-versioned-deployment-intent"])
        r, p = fixture()
        p["ingress"] = "tunnel-only"
        p["profile"] = "tunnel-only"
        self.assertIn("registry-listeners-do-not-match-profile", self.evaluate(r, p)["findings"])

    def test_invalid_inputs(self):
        for key, value in (("schema", True), ("profile", "fake"), ("architecture", "fake"),
                           ("public_opt_in", "yes"), ("bookmarks", "bad"), ("retire_lan_bookmarks", True),
                           ("public_scope", "dedicated-application-reviewed")):
            r, p = fixture()
            p[key] = value
            with self.assertRaises(ValueError):
                self.evaluate(r, p)
        for key in ("frontends", "workers", "bookmarks"):
            r, p = fixture()
            p[key] += copy.deepcopy(p[key])
            with self.assertRaises(ValueError):
                self.evaluate(r, p)
        r, p = fixture()
        p["frontends"][0]["mode"] = "fake"
        with self.assertRaises(ValueError):
            self.evaluate(r, p)

    def test_cli(self):
        r, p = fixture()
        r2, p2 = fixture("tunnel-only")
        for raw, code in ((json.dumps({"registry": r, "profile": p}).encode(), 0),
                          (json.dumps({"registry": r2, "profile": p2}).encode(), 1),
                          (b'{"secret":true}', 2), (b"x" * (256 * 1024 + 1), 2)):
            with patch("sys.argv", ["profile"]), patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(raw))), patch("sys.stdout", io.StringIO()) as out:
                self.assertEqual(main(), code)
                self.assertNotIn("secret", out.getvalue())
