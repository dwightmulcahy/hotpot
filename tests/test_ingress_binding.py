from __future__ import annotations

from dataclasses import replace
import unittest
from unittest.mock import patch

from hotpot_common.app_registry import RegistryCredentials, load_app_registry, parse_app_registry
from hotpot_common.ingress_binding import (
    ingress_groups, resolve_ingress_binding, validate_logical_configuration,
)
from test_registry_mixed_ingress import MIXED


class IngressBindingTests(unittest.TestCase):
    def setUp(self):
        self.registry = parse_app_registry(MIXED)
        self.app = self.registry.apps[0]
        self.desired = self.app.desired
        self.lan, self.public = self.desired.ingress_cores
        self.lan_listener, self.public_listener = self.desired.listeners

    def with_desired(self, **changes):
        return replace(self.registry, apps=(replace(self.app, desired=replace(self.desired, **changes)),))

    def test_exact_core_identity_and_isolated_credentials(self):
        lan = resolve_ingress_binding(self.registry, "example-lan")
        public = resolve_ingress_binding(self.registry, "example-public")
        self.assertEqual(lan.application_id, public.application_id)
        self.assertEqual(lan.instance_id, "example-lan")
        self.assertEqual(public.instance_id, "example-public")
        self.assertEqual(lan.client_ip_mode, "direct")
        self.assertEqual(lan.trusted_proxy_cidrs, ())
        self.assertEqual(public.client_ip_mode, "cloudflare")
        self.assertEqual(public.trusted_proxy_cidrs, ("172.21.0.4/32",))
        self.assertEqual(public.credentials.collector_token_file, "/run/secrets/example-public/collector")
        self.assertEqual(public.credentials.policy_token_file, "/run/secrets/example-public/policy")
        self.assertNotEqual(lan.credentials, public.credentials)
        self.assertNotIn("/run/secrets/", repr(public))
        self.assertNotIn("gateway-public:18081", repr(public))
        self.assertNotIn("172.21.0.5", repr(public))
        self.assertNotIn("example-public", self.registry.by_id())
        for ident in ("", "EXAMPLE-PUBLIC", "gateway-public", "../example-lan", None):
            with self.subTest(ident=ident), self.assertRaises(RuntimeError):
                resolve_ingress_binding(self.registry, ident)
        with self.assertRaises(RuntimeError):
            resolve_ingress_binding(replace(self.registry, schema_version=1), "example-public")
        # Existing primary API and all runtime loaders stay closed to mixed mode.
        with patch("pathlib.Path.read_bytes", return_value=MIXED.encode()), self.assertRaisesRegex(
                RuntimeError, "planning-only"):
            load_app_registry("/synthetic/registry.toml")

    def test_fail_closed_on_ambiguous_or_tampered_metadata(self):
        for changes in (
            {"ingress_cores": (self.public,)},
            {"ingress_cores": (self.public, self.public)},
            {"ingress_cores": (self.lan, replace(self.public, service=self.lan.service))},
            {"ingress_cores": (self.lan, replace(self.public, listener_port=9))},
            {"listeners": (self.lan_listener,)},
            {"listeners": (self.lan_listener, replace(self.public_listener, ingress="lan"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, scope="host", network="bad"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, scope="unknown"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, network=self.desired.network))},
            {"listeners": (self.lan_listener, replace(self.public_listener, trusted_peer="bad"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, trusted_peer="172.21.0.0/24"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, trusted_peer="8.8.8.8/32"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, trusted_peer="172.21.0.5/32"))},
            {"listeners": (self.lan_listener, replace(self.public_listener, cidrs=("192.0.2.0/24",)))},
            {"ingress_cores": (self.lan, replace(self.public, credentials=None))},
            {"ingress_cores": (self.lan, replace(self.public, credentials=self.lan.credentials))},
            {"ingress_cores": (self.lan, replace(self.public, credentials=RegistryCredentials(
                "/run/secrets/example-public/collector", "/run/secrets/example-public/collector")))},
        ):
            with self.subTest(changes=list(changes)), self.assertRaises(RuntimeError):
                resolve_ingress_binding(self.with_desired(**changes), "example-public")
        with self.assertRaisesRegex(RuntimeError, "Primary LAN"):
            resolve_ingress_binding(self.with_desired(ingress_cores=(
                replace(self.lan, service="wrong"), self.public)), "example-lan")
        with self.assertRaisesRegex(RuntimeError, "Unsupported direct"):
            resolve_ingress_binding(self.with_desired(listeners=(
                replace(self.lan_listener, cidrs=()), self.public_listener)), "example-lan")
        # Injected dataclass conflicts cannot be resolved as a distinct core.
        other = replace(self.app, instance_id="example-public", desired=None)
        with self.assertRaisesRegex(RuntimeError, "primary application identity"):
            resolve_ingress_binding(replace(self.registry, apps=(self.app, other)), "example-public")
        other = replace(other, instance_id="other", credentials=self.public.credentials)
        with self.assertRaisesRegex(RuntimeError, "credential scope conflicts"):
            resolve_ingress_binding(replace(self.registry, apps=(self.app, other)), "example-public")
        sibling = replace(self.lan, credentials=self.public.credentials)
        with self.assertRaisesRegex(RuntimeError, "conflicts with another core"):
            resolve_ingress_binding(self.with_desired(ingress_cores=(sibling, self.public)), "example-public")

    def test_loopback_is_exact_and_explicit(self):
        for address, trust in (("127.0.0.1", ("127.0.0.1/32",)), ("::1", ("::1/128",))):
            listener = replace(self.public_listener, address=address,
                               scope="host", network=None, trusted_peer=None)
            core = replace(self.public, listener_address=address, network_mode="host",
                           bind_address=address, bind_port=listener.port, bind_network=None)
            registry = self.with_desired(listeners=(self.lan_listener, listener),
                                         ingress_cores=(self.lan, core))
            self.assertEqual(resolve_ingress_binding(registry, "example-public").trusted_proxy_cidrs, trust)
        unsupported = replace(listener, address="127.0.0.2")
        with self.assertRaisesRegex(RuntimeError, "Unsupported loopback"):
            resolve_ingress_binding(self.with_desired(listeners=(self.lan_listener, unsupported),
                ingress_cores=(self.lan, replace(core, listener_address="127.0.0.2"))), "example-public")

    def test_logical_configuration_and_no_global_credentials(self):
        binding = resolve_ingress_binding(self.registry, "example-public")
        valid = {"bind": "172.21.0.5", "port": 8080, "upstream": "http://172.20.0.5:8080",
                 "client_ip_mode": "cloudflare", "trusted_proxy_cidrs": ("172.21.0.4/32",),
                 "credential_environment": {}}
        validate_logical_configuration(binding, **valid)
        validate_logical_configuration(binding, **{**valid, "upstream": "http://172.20.0.5:8080/"})
        for edits in (
            {"bind": "0.0.0.0"}, {"port": 8120}, {"port": True}, {"client_ip_mode": "direct"},
            {"trusted_proxy_cidrs": ("172.21.0.0/24",)}, {"trusted_proxy_cidrs": ["172.21.0.4/32"]},
            {"upstream": "https://172.20.0.5:8080"}, {"upstream": "http://web:8080"},
            {"upstream": "http://172.20.0.5:8081"}, {"upstream": "http://user:secret@172.20.0.5:8080"},
            {"upstream": "http://172.20.0.5:8080/private"}, {"upstream": "http://172.20.0.5:8080?"},
            {"upstream": "http://172.20.0.5:8080#"}, {"upstream": " http://172.20.0.5:8080"},
            {"upstream": "http://172.20.0.5:bad"}, {"upstream": None},
            {"credential_environment": None},
        ):
            with self.subTest(edits=list(edits)), self.assertRaises(RuntimeError):
                validate_logical_configuration(binding, **(valid | edits))
        for name in ("HOTPOT_ADMIN_TOKEN", "HOTPOT_ADMIN_TOKEN_FILE", "HOTPOT_COLLECTOR_TOKEN",
                     "HOTPOT_COLLECTOR_TOKEN_FILE", "HOTPOT_POLICY_TOKEN", "HOTPOT_POLICY_TOKEN_FILE"):
            with self.assertRaisesRegex(RuntimeError, "credential overrides"):
                validate_logical_configuration(binding, **(valid | {"credential_environment": {name: "synthetic"}}))
        lan = resolve_ingress_binding(self.registry, "example-lan")
        validate_logical_configuration(lan, bind="192.0.2.10", port=8120, upstream="http://172.20.0.5:8080",
                                       client_ip_mode="direct", trusted_proxy_cidrs=(), credential_environment={})
        without_address = resolve_ingress_binding(self.with_desired(backend_address=None), "example-public")
        validate_logical_configuration(without_address, **(valid | {"upstream": "http://web:8080"}))

    def test_safe_group_projection_keeps_legacy_and_does_not_leak(self):
        legacy = replace(self.app, instance_id="legacy", desired=None, credentials=None, service="legacy-gateway", url="http://legacy:18081")
        registry = replace(self.registry, apps=(legacy, self.app))
        self.assertEqual(ingress_groups(registry), (
            {"application_id": "example-lan", "cores": (
                {"instance_id": "example-lan", "ingress": "lan"},
                {"instance_id": "example-public", "ingress": "trusted-proxy"})},
            {"application_id": "legacy", "cores": ({"instance_id": "legacy", "ingress": "legacy"},)},
        ))


if __name__ == "__main__":
    unittest.main()
