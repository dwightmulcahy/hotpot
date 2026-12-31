import unittest
from unittest.mock import patch

from hotpot_common.app_registry import load_app_registry, parse_app_registry


MIXED = """
schema_version = 2
[[apps]]
id = "example-lan"
[apps.dashboard]
url = "http://gateway-lan:18081"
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
dashboard_url = "http://gateway-lan:18081"
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
listener_address = "192.0.2.10"
listener_port = 8120
[[apps.deployment.desired.ingress_cores]]
id = "example-public"
service = "gateway-public"
dashboard_url = "http://gateway-public:18081"
collector_token_file = "/run/secrets/example-public/collector"
policy_token_file = "/run/secrets/example-public/policy"
listener_address = "172.21.0.5"
listener_port = 8080
"""


class MixedIngressRegistryTests(unittest.TestCase):
    def test_private_and_host_listener_scopes(self):
        registry = parse_app_registry(MIXED)
        app = registry.by_id()["example-lan"]
        self.assertEqual(len(app.desired.ingress_cores), 2)
        public = app.desired.ingress_cores[1]
        self.assertEqual(public.instance_id, "example-public")
        self.assertEqual(app.desired.listeners[1].trusted_peer, "172.21.0.4/32")
        self.assertEqual(app.desired.listeners[1].scope, "private-network")
        self.assertNotIn(public.instance_id, registry.by_id())
        # Prevent unsupported runtime consumers silently activating partial dual-core metadata.
        with patch("pathlib.Path.read_bytes", return_value=MIXED.encode()), self.assertRaisesRegex(
                RuntimeError, "planning-only"):
            load_app_registry("/example/registry.toml")
        host = MIXED.replace('scope = "private-network"\nnetwork = "tunnel-net"\ntrusted_peer = "172.21.0.4/32"\n', "").replace("172.21.0.5", "127.0.0.1")
        self.assertEqual(parse_app_registry(host).apps[0].desired.listeners[1].scope, "host")
        with self.assertRaises(RuntimeError):
            parse_app_registry(host.replace("127.0.0.1", "172.21.0.5"))
        with self.assertRaises(RuntimeError):
            parse_app_registry(host.replace('ingress = "trusted-proxy"', 'ingress = "trusted-proxy"\ncidrs = ["172.21.0.0/24"]'))
        legacy = host.split("[[apps.deployment.desired.ingress_cores]]")[0]
        with patch("pathlib.Path.read_bytes", return_value=legacy.encode()):
            self.assertEqual(load_app_registry("/example/registry.toml").apps[0].desired.ingress_cores, ())

    def test_bad_private_scope(self):
        for old, new in (
            ('scope = "private-network"', 'scope = "unrecognized"'),
            ('ingress = "trusted-proxy"', 'ingress = "lan"'),
            ("172.21.0.5", "8.8.8.8"),
            ('trusted_peer = "172.21.0.4/32"', 'trusted_peer = "172.21.0.0/24"'),
            ('trusted_peer = "172.21.0.4/32"', 'trusted_peer = "172.21.0.5/32"'),
            ('trusted_peer = "172.21.0.4/32"', 'trusted_peer = "127.0.0.1/32"'),
            ('trusted_peer = "172.21.0.4/32"', 'trusted_peer = "8.8.8.8/32"'),
            ('network = "tunnel-net"', 'network = "backend-net"'),
            ('scope = "private-network"', 'scope = "host"'),
            ('network = "tunnel-net"', 'network = "../bad"'),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(RuntimeError):
                parse_app_registry(MIXED.replace(old, new))
        with self.assertRaisesRegex(RuntimeError, "explicit separate"):
            parse_app_registry(MIXED.split("[[apps.deployment.desired.ingress_cores]]")[0])

    def test_core_records_and_primary_match(self):
        head, first, second = MIXED.split("[[apps.deployment.desired.ingress_cores]]")
        for old, new in (
            ('id = "example-public"', 'id = "Bad:ID"'),
            ('dashboard_url = "http://gateway-public:18081"', 'dashboard_url = 1'),
            ('dashboard_url = "http://gateway-public:18081"', 'dashboard_url = "http://gateway-public"'),
            ('dashboard_url = "http://gateway-public:18081"', 'dashboard_url = "http://gateway-public:18081/?token=secret"'),
            ('collector_token_file = "/run/secrets/example-public/collector"', 'collector_token_file = "/run/secrets/example-lan/collector"'),
            ('collector_token_file = "/run/secrets/example-public/collector"', 'collector_token_file = "/run/secrets/example-public/policy"'),
            ('collector_token_file = "/run/secrets/example-public/collector"', 'collector_token_file = "/run/secrets/example-public/../collector"'),
            ('listener_port = 8080', 'listener_port = 8081'),
            ('service = "gateway-public"', 'service = "gateway-lan"'),
            ('service = "gateway-public"', 'service = "worker"'),
            ('service = "gateway-public"', 'service = "web"'),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(RuntimeError):
                parse_app_registry(head + "[[apps.deployment.desired.ingress_cores]]" + first +
                                   "[[apps.deployment.desired.ingress_cores]]" + second.replace(old, new))
        with self.assertRaisesRegex(RuntimeError, "primary app"):
            parse_app_registry(head + "[[apps.deployment.desired.ingress_cores]]" +
                               first.replace('service = "gateway-lan"', 'service = "another"') +
                               "[[apps.deployment.desired.ingress_cores]]" + second)
        with self.assertRaisesRegex(RuntimeError, "exactly two"):
            parse_app_registry(head + "[[apps.deployment.desired.ingress_cores]]" + first)
        wrong_kind = head.replace('scope = "private-network"\nnetwork = "tunnel-net"\ntrusted_peer = "172.21.0.4/32"\n', 'cidrs = ["172.21.0.0/24"]\n').replace('ingress = "trusted-proxy"','ingress = "lan"').replace('tunnel_id = "example-tunnel"\n','')
        with self.assertRaisesRegex(RuntimeError, "distinct LAN"):
            parse_app_registry(wrong_kind + "[[apps.deployment.desired.ingress_cores]]" + first +
                               "[[apps.deployment.desired.ingress_cores]]" + second)

    def test_cross_app_conflict(self):
        new = """
[[apps]]
id = "other"
[apps.dashboard]
url = "http://other:18081"
[apps.deployment]
service = "other-gateway"
[apps.credentials]
collector_token_file = "/run/secrets/other/collector"
policy_token_file = "/run/secrets/other/policy"
"""
        self.assertEqual(len(parse_app_registry(MIXED + new).apps), 2)
        for old, replacement in (
            ('id = "other"', 'id = "example-public"'),
            ('service = "other-gateway"', 'service = "gateway-public"'),
            ('service = "other-gateway"', 'service = "gateway-lan"'),
            ('url = "http://other:18081"', 'url = "http://gateway-public:18081"'),
            ('url = "http://other:18081"', 'url = "http://gateway-lan:18081"'),
            ('collector_token_file = "/run/secrets/other/collector"', 'collector_token_file = "/run/secrets/example-public/collector"'),
            ('collector_token_file = "/run/secrets/other/collector"', 'collector_token_file = "/run/secrets/example-lan/collector"'),
        ):
            with self.subTest(old=old, replacement=replacement), self.assertRaises(RuntimeError):
                parse_app_registry(MIXED + new.replace(old, replacement))
        with self.assertRaisesRegex(RuntimeError, "network or peer conflict"):
            parse_app_registry(MIXED.replace('backend_address = "172.20.0.5"', 'backend_address = "172.21.0.4"'))


if __name__ == "__main__":
    unittest.main()
