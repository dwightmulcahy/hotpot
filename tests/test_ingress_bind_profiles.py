import io
import os
import unittest
from dataclasses import replace
from unittest.mock import patch

from hotpot_common.app_registry import parse_app_registry, load_app_registry, _core_bind
from hotpot_common.ingress_binding import ingress_groups, resolve_ingress_binding
from hotpot import config, main as core_main
from dashboard import main as dashboard_main, split_status


BRIDGE = """
schema_version = 2
[[apps]]
id = "example-lan"
profiles = ["generic"]
[apps.dashboard]
url = "http://172.20.0.6:8080"
[apps.deployment]
service = "gateway-lan"
[apps.credentials]
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
[apps.cloudflare]
zone_id = "example-zone"
hosts = ["example.test"]
[apps.deployment.desired]
project = "example"
backend_service = "web"
backend_protocol = "http"
backend_port = 8080
network = "backend-net"
backend_address = "172.20.0.5"
workers = ["worker"]
tunnel_id = "example-tunnel"
[[apps.deployment.desired.listeners]]
address = "192.0.2.10"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]
[[apps.deployment.desired.listeners]]
address = "172.21.0.5"
port = 8080
ingress = "trusted-proxy"
scope = "private-network"
network = "tunnel-net"
trusted_peer = "172.21.0.4/32"
[[apps.deployment.desired.ingress_cores]]
id = "example-lan"
service = "gateway-lan"
dashboard_url = "http://172.20.0.6:8080"
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
listener_address = "192.0.2.10"
listener_port = 8120
network_mode = "bridge"
bind_address = "172.20.0.6"
bind_port = 8080
bind_network = "backend-net"
[[apps.deployment.desired.ingress_cores]]
id = "example-public"
service = "gateway-public"
dashboard_url = "http://172.21.0.5:8080"
collector_token_file = "/run/secrets/example-public/collector"
policy_token_file = "/run/secrets/example-public/policy"
listener_address = "172.21.0.5"
listener_port = 8080
"""

PUBLIC = """schema_version = 2
[[apps]]
id = "public-only"
profiles = ["generic"]
[apps.dashboard]
url = "http://172.21.0.5:8080"
[apps.deployment]
service = "gateway-public"
[apps.credentials]
collector_token_file = "/run/secrets/public-only/collector"
policy_token_file = "/run/secrets/public-only/policy"
[apps.cloudflare]
zone_id = "example-zone"
hosts = ["example.test"]
[apps.deployment.desired]
project = "example"
backend_service = "web"
backend_protocol = "http"
backend_port = 8080
network = "backend-net"
backend_address = "172.20.0.5"
workers = ["worker"]
tunnel_id = "example-tunnel"
public_only = true
[[apps.deployment.desired.listeners]]
address = "172.21.0.5"
port = 8080
ingress = "trusted-proxy"
scope = "private-network"
network = "tunnel-net"
trusted_peer = "172.21.0.4/32"
[[apps.deployment.desired.ingress_cores]]
id = "public-only"
service = "gateway-public"
dashboard_url = "http://172.21.0.5:8080"
collector_token_file = "/run/secrets/public-only/collector"
policy_token_file = "/run/secrets/public-only/policy"
listener_address = "172.21.0.5"
listener_port = 8080
network_mode = "bridge"
bind_address = "172.21.0.5"
bind_port = 8080
bind_network = "tunnel-net"
"""


def core_env(instance_id, bind, mode="direct", trust=""):
    return {"HOTPOT_ENABLE_SPLIT_INGRESS": "true", "HOTPOT_APP_REGISTRY": "/example/registry.toml",
            "HOTPOT_INSTANCE_ID": instance_id, "HOTPOT_BIND": bind, "HOTPOT_PORT": "8080",
            "HOTPOT_UPSTREAM": "http://172.20.0.5:8080", "HOTPOT_CLIENT_IP_MODE": mode,
            "HOTPOT_TRUSTED_PROXY_CIDRS": trust}


class BindProfileTests(unittest.TestCase):
    def test_bridge_mapping_and_core_startup(self):
        registry = parse_app_registry(BRIDGE)
        lan = resolve_ingress_binding(registry, "example-lan")
        self.assertEqual((lan.bind, lan.port, lan.network_mode, lan.bind_network),
                         ("172.20.0.6", 8080, "bridge", "backend-net"))
        self.assertEqual((lan.publication_address, lan.publication_port), ("192.0.2.10", 8120))
        trusted = resolve_ingress_binding(registry, "example-public")
        self.assertEqual((trusted.bind, trusted.port, trusted.bind_network),
                         ("172.21.0.5", 8080, "tunnel-net"))
        self.assertIsNone(trusted.publication_address)
        self.assertIsNone(trusted.publication_port)
        with patch.dict(os.environ, core_env("example-lan", "172.20.0.6"), clear=True), patch(
                "pathlib.Path.open", return_value=io.BytesIO(BRIDGE.encode())), patch.object(
                config, "_scoped_file_secret", side_effect=["collector", "policy"]) as read:
            settings = config.Settings.from_env()
            self.assertEqual((settings.bind, settings.port), ("172.20.0.6", 8080))
            self.assertEqual([call.args[0] for call in read.call_args_list],
                ["/run/secrets/example-lan/collector", "/run/secrets/example-lan/policy"])
        with patch.dict(os.environ, core_env("example-lan", "192.0.2.10"), clear=True), patch(
                "pathlib.Path.open", return_value=io.BytesIO(BRIDGE.encode())), patch.object(
                config, "_scoped_file_secret") as read:
            with self.assertRaises(RuntimeError):
                config.Settings.from_env()
            read.assert_not_called()

    def test_public_only_explicit_scope(self):
        registry = parse_app_registry(PUBLIC)
        binding = resolve_ingress_binding(registry, "public-only")
        self.assertEqual(binding.application_id, "public-only")
        self.assertEqual(binding.client_ip_mode, "cloudflare")
        self.assertEqual(binding.trusted_proxy_cidrs, ("172.21.0.4/32",))
        self.assertIsNone(binding.publication_address)
        self.assertEqual(ingress_groups(registry), ({"application_id": "public-only",
            "cores": ({"instance_id": "public-only", "ingress": "trusted-proxy"},)},))
        with patch.dict(os.environ, core_env("public-only", "172.21.0.5", "cloudflare", "172.21.0.4/32"), clear=True), patch(
                "pathlib.Path.open", return_value=io.BytesIO(PUBLIC.encode())), patch.object(
                config, "_scoped_file_secret", side_effect=["collector", "policy"]) as read:
            settings = config.Settings.from_env()
            self.assertTrue(settings.split_ingress)
            self.assertEqual(settings.instance_id, "public-only")
            self.assertIsNone(settings.admin_token)
            self.assertTrue(all("/public-only/" in call.args[0] for call in read.call_args_list))
        with patch("pathlib.Path.read_bytes", return_value=PUBLIC.encode()), self.assertRaisesRegex(
                RuntimeError, "planning-only"):
            load_app_registry("/example/registry.toml")
        host = PUBLIC.replace('scope = "private-network"\nnetwork = "tunnel-net"\ntrusted_peer = "172.21.0.4/32"\n', "").replace(
            'network_mode = "bridge"', 'network_mode = "host"').replace('bind_network = "tunnel-net"\n', "").replace("172.21.0.5", "127.0.0.1")
        local = resolve_ingress_binding(parse_app_registry(host), "public-only")
        self.assertEqual(local.network_mode, "host")
        self.assertEqual(local.trusted_proxy_cidrs, ("127.0.0.1/32",))
        self.assertIsNone(local.publication_port)
        unsupported = host.replace('network_mode = "host"', 'network_mode = "bridge"\nbind_network = "backend-net"')
        with self.assertRaisesRegex(RuntimeError, "Unsupported bridge"):
            parse_app_registry(unsupported)
        trusted_core = registry.apps[0].desired.ingress_cores[0]
        trusted_listener = registry.apps[0].desired.listeners[0]
        with self.assertRaisesRegex(RuntimeError, "distinct from backend"):
            _core_bind(trusted_core, trusted_listener, trusted_listener.network)

    def test_profile_entrypoints_use_actual_bind_not_publication(self):
        for body, own_id, bind, mode, trust in (
                (BRIDGE, "example-lan", "172.20.0.6", "direct", ""),
                (PUBLIC, "public-only", "172.21.0.5", "cloudflare", "172.21.0.4/32")):
            with patch.dict(os.environ, core_env(own_id, bind, mode, trust), clear=True), patch(
                    "pathlib.Path.open", return_value=io.BytesIO(body.encode())), patch.object(
                    config, "_scoped_file_secret", side_effect=["collector", "policy"]), patch.object(
                    core_main.sys, "argv", ["hotpot"]), patch.object(core_main, "run_preflight", return_value={"ok": True}), patch.object(
                    core_main, "build_app", return_value="mock"), patch.object(core_main.web, "run_app") as run:
                core_main.main()
                run.assert_called_once_with("mock", host=bind, port=8080, access_log=None)
            current = {split_status.FLAG: "true", "HOTPOT_APP_REGISTRY": "/example/registry.toml",
                       "HOTPOT_DASHBOARD_TOKEN": "viewer"}
            tokens = ["collector-a", "collector-b"] if body == BRIDGE else ["collector-c"]
            with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(
                    body.encode())), patch.object(split_status, "read_scoped_token", side_effect=tokens), patch.object(
                    dashboard_main.sys, "argv", ["dashboard"]), patch.object(
                    dashboard_main, "build_app") as legacy, patch.object(split_status.web, "run_app") as run:
                dashboard_main.main()
                legacy.assert_not_called()
                self.assertEqual({route.method for route in run.call_args.args[0].router.routes()}, {"GET"})

    def test_invalid_bridge_mapping(self):
        mutations = (
            ('network_mode = "bridge"', ''),
            ('network_mode = "bridge"', 'network_mode = "unknown"'),
            ('network_mode = "bridge"', 'network_mode = "host"'),
            ('bind_address = "172.20.0.6"', 'bind_address = "0.0.0.0"'),
            ('bind_address = "172.20.0.6"', 'bind_address = "192.0.2.10"'),
            ('bind_address = "172.20.0.6"', 'bind_address = "8.8.8.8"'),
            ('bind_address = "172.20.0.6"', 'bind_address = "172.20.0.5"'),
            ('bind_address = "172.20.0.6"', 'bind_address = "172.21.0.4"'),
            ('bind_port = 8080', 'bind_port = true'),
            ('bind_network = "backend-net"', 'bind_network = "tunnel-net"'),
        )
        for old, new in mutations:
            with self.subTest(old=old, new=new), self.assertRaises(RuntimeError):
                parse_app_registry(BRIDGE.replace(old, new))
        host = BRIDGE.replace('network_mode = "bridge"\nbind_address = "172.20.0.6"\nbind_port = 8080\nbind_network = "backend-net"\n', "")
        binding = resolve_ingress_binding(parse_app_registry(host), "example-lan")
        self.assertEqual(binding.network_mode, "host")
        self.assertEqual(binding.bind, "192.0.2.10")
        self.assertIsNone(binding.publication_port)
        host_mismatch = host.replace("listener_port = 8120\n", 'listener_port = 8120\nnetwork_mode = "host"\nbind_address = "172.20.0.6"\n')
        with self.assertRaisesRegex(RuntimeError, "must equal"):
            parse_app_registry(host_mismatch)
        second = BRIDGE.replace("example", "another").replace("gateway-", "alternate-").replace(
            "172.20.0.5", "172.20.0.15").replace("172.21.0.5", "172.22.0.5").replace(
            "172.21.0.4", "172.22.0.4").replace("tunnel-net", "alternate-tunnel").replace(
            "192.0.2.10", "192.0.2.11").replace("schema_version = 2", "")
        # Distinct URL required by existing scope rules; duplicate actual bind
        # remains invalid even if another endpoint uses another port.
        second = second.replace("http://172.20.0.6:8080", "http://172.20.0.6:8081")
        with self.assertRaisesRegex(RuntimeError, "LAN bridge bind address conflicts"):
            parse_app_registry(BRIDGE + second)

    def test_invalid_public_only_and_tampered_binding(self):
        for old, new in (
            ("public_only = true", "public_only = false"),
            ("public_only = true", "public_only = 1"),
            ('scope = "private-network"', 'scope = "host"'),
            ('bind_address = "172.21.0.5"', 'bind_address = "172.21.0.6"'),
            ('bind_network = "tunnel-net"', 'bind_network = "backend-net"'),
            ('network_mode = "bridge"', 'network_mode = "host"'),
            ('id = "public-only"\nservice = "gateway-public"', 'id = "other"\nservice = "gateway-public"'),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(RuntimeError):
                parse_app_registry(PUBLIC.replace(old, new))
        with self.assertRaisesRegex(RuntimeError, "explicit trusted core"):
            parse_app_registry(PUBLIC.split("[[apps.deployment.desired.ingress_cores]]")[0])
        record = PUBLIC.split("[[apps.deployment.desired.ingress_cores]]")[1]
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            parse_app_registry(PUBLIC + "[[apps.deployment.desired.ingress_cores]]" + record)
        with self.assertRaisesRegex(RuntimeError, "Public-only core must match"):
            parse_app_registry(PUBLIC.replace('[apps.deployment]\nservice = "gateway-public"', '[apps.deployment]\nservice = "wrong"'))
        with self.assertRaisesRegex(RuntimeError, "Trusted ingress core cannot"):
            parse_app_registry(BRIDGE.replace('service = "gateway-public"', 'service = "worker"'))
        with self.assertRaisesRegex(RuntimeError, "conflicts with another app scope"):
            parse_app_registry(BRIDGE + '\n[[apps]]\nid = "example-public"\n[apps.dashboard]\nurl = "http://elsewhere:80"\n')
        invalid_lan = PUBLIC.replace('ingress = "trusted-proxy"', 'ingress = "lan"').replace(
            'scope = "private-network"\nnetwork = "tunnel-net"\ntrusted_peer = "172.21.0.4/32"\n',
            'cidrs = ["172.21.0.0/24"]\n').replace('tunnel_id = "example-tunnel"\n', "")
        with self.assertRaises(RuntimeError):
            parse_app_registry(invalid_lan)
        registry = parse_app_registry(BRIDGE)
        app = registry.apps[0]
        desired = app.desired
        for changed in (replace(desired, public_only=1), replace(desired, tunnel_id=None),
                        replace(desired, ingress_cores=(desired.ingress_cores[0],)),
                        replace(desired, ingress_cores=(replace(desired.ingress_cores[0],
                            bind_address=desired.backend_address), desired.ingress_cores[1])),
                        replace(desired, ingress_cores=(replace(desired.ingress_cores[0],
                            bind_address=desired.listeners[1].address), desired.ingress_cores[1]))):
            with self.assertRaises(RuntimeError):
                resolve_ingress_binding(replace(registry, apps=(replace(app, desired=changed),)), "example-lan")
        registry = parse_app_registry(PUBLIC)
        app = registry.apps[0]
        core = replace(app.desired.ingress_cores[0], service="wrong")
        with self.assertRaisesRegex(RuntimeError, "Primary public-only"):
            resolve_ingress_binding(replace(registry, apps=(replace(app, desired=replace(
                app.desired, ingress_cores=(core,))),)), "public-only")
        

class ProfileStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_status_only_uses_actual_bridge_bind_and_public_only(self):
        for body, tokens, expected_ids in ((BRIDGE, ["lan-token", "public-token"], ["example-lan", "example-public"]),
                                            (PUBLIC, ["public-token"], ["public-only"])):
            current = {split_status.FLAG: "true", "HOTPOT_APP_REGISTRY": "/example/registry.toml",
                       "HOTPOT_DASHBOARD_TOKEN": "viewer"}
            with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(
                    body.encode())), patch.object(split_status, "read_scoped_token", side_effect=tokens) as read:
                settings = split_status.load_status_settings()
            self.assertEqual([source.binding.instance_id for source in settings.sources], expected_ids)
            self.assertEqual(read.call_count, len(tokens))
            async def fetch(source):
                binding = source.binding
                self.assertEqual(binding.dashboard_url, f"http://{binding.bind}:{binding.port}")
                return {"instance_id": binding.instance_id, "healthy": True, "stats": {"proxied": 1},
                        "deployment": {"instance_id": binding.instance_id,
                            "config": {"bind": binding.bind, "port": binding.port,
                                       "upstream": "http://172.20.0.5:8080",
                                       "client_ip_mode": binding.client_ip_mode,
                                       "trusted_proxy_cidrs": list(binding.trusted_proxy_cidrs)},
                            "secret_sources": {"admin_token": "unset", "collector_token": "registry-file", "policy_token": "registry-file"}}}
            report = await split_status.collect_grouped(settings, fetch)
            self.assertEqual([row["instance_id"] for row in report["applications"][0]["cores"]], expected_ids)
            self.assertTrue(all(row["healthy"] for row in report["applications"][0]["cores"]))
            self.assertFalse(report["actions_enabled"])


if __name__ == "__main__":
    unittest.main()
