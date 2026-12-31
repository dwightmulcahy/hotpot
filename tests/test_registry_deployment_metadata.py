import unittest

from hotpot_common.app_registry import parse_app_registry


LEGACY = """
[[apps]]
id = "one"
[apps.dashboard]
url = "http://127.0.0.1:18100"
[apps.deployment]
service = "gateway-one"
"""

DESIRED = """
[apps.deployment.desired]
project = "demo"
backend_service = "app-one"
backend_protocol = "http"
backend_port = 8080
network = "demo-net"
backend_address = "172.20.0.25"
workers = ["worker"]
health_path = "/health"
tunnel_id = "example-tunnel"

[[apps.deployment.desired.listeners]]
address = "192.0.2.10"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]

[[apps.deployment.desired.listeners]]
address = "127.0.0.1"
port = 18120
ingress = "trusted-proxy"

[apps.cloudflare]
zone_id = "zone"
hosts = ["one.example.com"]
"""

V2 = "schema_version = 2\n" + LEGACY + DESIRED


class DeploymentMetadataTests(unittest.TestCase):
    def test_legacy_and_versioned(self):
        legacy = parse_app_registry(LEGACY)
        self.assertEqual(legacy.schema_version, 1)
        self.assertIsNone(legacy.apps[0].desired)
        self.assertEqual(legacy.apps[0].service, "gateway-one")
        record = parse_app_registry(V2)
        self.assertEqual(record.schema_version, 2)
        desired = record.apps[0].desired
        self.assertEqual(desired.backend_port, 8080)
        self.assertEqual(desired.backend_address, "172.20.0.25")
        self.assertEqual(desired.workers, ("worker",))
        self.assertEqual(desired.listeners[0].cidrs, ("192.0.2.0/24",))
        self.assertEqual(desired.listeners[1].address, "127.0.0.1")
        self.assertEqual(desired.health_path, "/health")
        self.assertIsNone(parse_app_registry("schema_version = 2\n" + LEGACY).apps[0].desired)
        for version in ("true", "3", '"2"'):
            with self.subTest(version=version), self.assertRaises(RuntimeError):
                parse_app_registry("schema_version = " + version + "\n" + LEGACY)
        with self.assertRaises(RuntimeError):
            parse_app_registry(LEGACY + DESIRED)

    def test_optional_lan_only_fields(self):
        base = V2.replace('backend_address = "172.20.0.25"\n', "").replace('workers = ["worker"]\n', "").replace('health_path = "/health"\n', "").replace('tunnel_id = "example-tunnel"\n', "")
        start = base.index('[[apps.deployment.desired.listeners]]\naddress = "127.0.0.1"')
        base = base[:start]
        desired = parse_app_registry(base).apps[0].desired
        self.assertIsNone(desired.backend_address)
        self.assertEqual(desired.workers, ())
        self.assertEqual(desired.health_path, "/")
        self.assertIsNone(desired.tunnel_id)

    def test_invalid_metadata(self):
        mutations = (
            ('project = "demo"', 'project = "a/b"'),
            ('backend_port = 8080', 'backend_port = true'),
            ('backend_protocol = "http"', 'backend_protocol = "ftp"'),
            ('backend_address = "172.20.0.25"', 'backend_address = "0.0.0.0"'),
            ('backend_address = "172.20.0.25"', 'backend_address = "127.0.0.1"'),
            ('backend_address = "172.20.0.25"', 'backend_address = 1'),
            ('workers = ["worker"]', 'workers = "worker"'),
            ('workers = ["worker"]', 'workers = ["worker", "worker"]'),
            ('workers = ["worker"]', 'workers = ["app-one"]'),
            ('workers = ["worker"]', 'workers = ["gateway-one"]'),
            ('health_path = "/health"', 'health_path = "/health?password=secret"'),
            ('health_path = "/health"', 'health_path = "/../health"'),
            ('ingress = "lan"', 'ingress = "other"'),
            ('cidrs = ["192.0.2.0/24"]', 'cidrs = "192.0.2.0/24"'),
            ('cidrs = ["192.0.2.0/24"]', 'cidrs = ["0.0.0.0/0"]'),
            ('cidrs = ["192.0.2.0/24"]', 'cidrs = ["2001:db8::/64"]'),
            ('cidrs = ["192.0.2.0/24"]', 'cidrs = [1]'),
            ('cidrs = ["192.0.2.0/24"]', 'cidrs = []'),
            ('address = "192.0.2.10"', 'address = "127.0.0.1"'),
            ('address = "127.0.0.1"', 'address = "192.0.2.10"'),
            ('ingress = "trusted-proxy"', 'ingress = "trusted-proxy"\ncidrs = ["192.0.2.0/24"]'),
            ('tunnel_id = "example-tunnel"', ''),
            ('service = "gateway-one"', ''),
            ('service = "gateway-one"', 'service = "app-one"'),
            ('service = "gateway-one"', 'service = "!"'),
            ('project = "demo"', 'project = "demo"\npassword = "DO-NOT-ECHO"'),
        )
        for old, new in mutations:
            with self.subTest(old=old, new=new), self.assertRaises(RuntimeError) as failure:
                parse_app_registry(V2.replace(old, new))
            self.assertNotIn("DO-NOT-ECHO", str(failure.exception))
        with self.assertRaises(RuntimeError):
            parse_app_registry(V2.split("[[apps.deployment.desired.listeners]]")[0])
        with self.assertRaises(RuntimeError):
            parse_app_registry(V2.split("[apps.cloudflare]")[0])
        with self.assertRaises(RuntimeError):
            parse_app_registry("schema_version = 2\n" + LEGACY.replace('[apps.deployment]', '[apps.deployment]\ndesired = "invalid"'))

    def test_conflicts(self):
        second = (LEGACY + DESIRED).replace('id = "one"', 'id = "two"').replace("gateway-one", "gateway-two").replace("one.example.com", "two.example.com")
        with self.assertRaisesRegex(RuntimeError, "hostnames"):
            parse_app_registry(V2 + second.replace("two.example.com", "one.example.com"))
        with self.assertRaisesRegex(RuntimeError, "service references"):
            parse_app_registry(V2 + second)
        second = second.replace("app-one", "app-two").replace('"worker"', '"worker-two"')
        with self.assertRaisesRegex(RuntimeError, "address conflict"):
            parse_app_registry(V2 + second)
        second = second.replace("172.20.0.25", "172.20.0.26")
        with self.assertRaisesRegex(RuntimeError, "listener conflict"):
            parse_app_registry(V2 + second)
        with self.assertRaisesRegex(RuntimeError, "must not overlap"):
            parse_app_registry(V2.replace('backend_address = "172.20.0.25"', 'backend_address = "192.0.2.10"'))
        second = second.replace("8120", "8122").replace("18120", "18122")
        self.assertEqual(len(parse_app_registry(V2 + second).apps), 2)


if __name__ == "__main__":
    unittest.main()
