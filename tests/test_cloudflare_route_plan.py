import json
import unittest
from urllib.parse import urlsplit, parse_qs
from uuid import UUID

from scripts import cloudflare_route_plan as cf

ACCOUNT = "a" * 32
ZONE = "b" * 32
DNS_ID = "c" * 32
TUNNEL = "12345678-1234-1234-1234-123456789abc"
HOST = "app.example.test"
ZONE_NAME = "example.test"
ORIGIN = "http://172.30.0.11:8080"
READ_TOKEN = "synthetic_read_token_123"
ZONE_PATH = "/client/v4/zones"
TUNNEL_PATH = f"/client/v4/accounts/{ACCOUNT}/cfd_tunnel"
INGRESS_PATH = TUNNEL_PATH + f"/{TUNNEL}/configurations"
DNS_PATH = f"/client/v4/zones/{ZONE}/dns_records"


def envelope(rows, page=1, total_pages=1, total_count=None):
    return {"success": True, "errors": [], "result": rows,
            "result_info": {"page": page, "total_pages": total_pages, "count": len(rows),
                            "total_count": len(rows) if total_count is None else total_count}}


def target():
    return {"public_ingress": "approved-planning", "authorization_ref": "fixture-approved",
            "account_id": ACCOUNT, "zone_name": ZONE_NAME, "zone_id": ZONE,
            "tunnel_id": TUNNEL, "hostname": HOST, "trusted_proxy_origin": ORIGIN,
            "backend_origin": "http://172.30.0.12:8080", "origin_snapshot": "d" * 64,
            "origin_scope": "separate-trusted-proxy"}


def cname():
    return {"id": DNS_ID, "name": HOST, "type": "CNAME",
            "content": f"{TUNNEL}.cfargotunnel.com", "proxied": True}


def route():
    return {"hostname": HOST, "service": ORIGIN}


class FakeTransport:
    def __init__(self):
        self.responses = {
            ZONE_PATH: envelope([{"id": ZONE, "name": ZONE_NAME,
                                 "account": {"id": ACCOUNT}, "status": "active"}]),
            TUNNEL_PATH: envelope([{"id": TUNNEL, "config_src": "cloudflare", "status": "healthy",
                                   "connections": [{"token": "do-not-retain"}]}]),
            INGRESS_PATH: {"success": True, "result": {"config": {"ingress": [
                {"hostname": "unrelated.example.test", "service": "http://user:password@backend:8080"},
                {"service": "http_status:404"}]}}},
            DNS_PATH: envelope([]),
        }
        self.calls = []

    def __call__(self, method, url, headers):
        parsed = urlsplit(url)
        assert parsed.scheme == "https" and parsed.netloc == "api.cloudflare.com"
        assert method == "GET"
        assert headers == {"Authorization": f"Bearer {READ_TOKEN}", "Accept": "application/json"}
        self.calls.append((method, parsed.path, parse_qs(parsed.query)))
        response = self.responses[parsed.path]
        if isinstance(response, list):
            response = response[int(parse_qs(parsed.query)["page"][0]) - 1]
        return response if isinstance(response, bytes) else json.dumps(response).encode()

    @property
    def routes(self):
        return self.responses[INGRESS_PATH]["result"]["config"]["ingress"]

    def client(self):
        return cf.ReadClient(READ_TOKEN, self)


class PlanTests(unittest.TestCase):
    def test_missing_and_retained_routes(self):
        fake = FakeTransport()
        proposal = cf.plan_route(fake.client(), target())
        self.assertEqual(proposal.status, "proposal-only")
        self.assertEqual(proposal.route_action, "propose-insert-before-catchall")
        self.assertEqual(proposal.dns_action, "propose-create-proxied-cname")
        self.assertFalse(proposal.redacted_summary["write_authorized"])
        self.assertNotIn(HOST, str(proposal))
        self.assertNotIn(READ_TOKEN, str(proposal.redacted_summary))
        self.assertNotIn("password", str(fake.client().ingress(ACCOUNT, TUNNEL)))
        self.assertEqual(fake.calls[0][2]["name"], [ZONE_NAME])
        self.assertEqual(fake.calls[1][2]["is_deleted"], ["false"])
        self.assertEqual(fake.calls[3][2]["name.exact"], [HOST])
        fake.routes.insert(0, route())
        fake.responses[DNS_PATH] = envelope([cname()])
        retained = cf.plan_route(fake.client(), target())
        self.assertEqual(retained.status, "no-change")
        self.assertNotEqual(proposal.projection_digest, retained.projection_digest)
        fake.routes[0]["service"] = "http://172.30.0.12:8080"
        self.assertEqual(cf.plan_route(fake.client(), target()).route_action, "propose-origin-change")

    def test_conflicting_ingress_and_dns(self):
        variants = [
            [{"hostname": "*.example.test", "service": ORIGIN}],
            [route() | {"path": "/private"}],
            [route() | {"originRequest": {"headers": {"Authorization": "secret"}}}],
            [route() | {"unknown": "secret"}],
            [route(), route()],
            [route() | {"service": "http://user:secret@proxy:80"}],
            [route() | {"service": "http_status:404"}],
            [{"service": "http_status:404"}],
        ]
        for rows in variants:
            fake = FakeTransport()
            fake.routes[:0] = rows
            proposal = cf.plan_route(fake.client(), target())
            self.assertEqual(proposal.route_action, "conflict")
            self.assertEqual(proposal.status, "needs-operator-review")
            self.assertNotIn("secret", str(proposal))
        fake = FakeTransport()
        fake.routes[-1]["service"] = ORIGIN
        self.assertEqual(cf.plan_route(fake.client(), target()).route_action, "conflict")
        fake = FakeTransport()
        fake.responses[INGRESS_PATH]["result"]["config"]["originRequest"] = {"secret": "not-retained"}
        self.assertEqual(cf.plan_route(fake.client(), target()).route_action, "conflict")
        for dns in [[cname() | {"type": "TXT", "content": "secret"}],
                    [cname() | {"proxied": False}], [cname() | {"content": "wrong.example.test"}],
                    [cname() | {"content": "bad url"}], [cname(), cname() | {"id": "d" * 32}]]:
            fake = FakeTransport()
            fake.responses[DNS_PATH] = envelope(dns)
            proposal = cf.plan_route(fake.client(), target())
            self.assertEqual(proposal.dns_action, "conflict")
            self.assertNotIn("secret", str(fake.client().dns(ZONE, HOST)))

    def test_validation_before_transport(self):
        fake = FakeTransport()
        mutations = [
            {"public_ingress": "disabled"}, {"origin_scope": "lan"}, {"origin_snapshot": "bad"},
            {"backend_origin": ORIGIN}, {"backend_origin": "https://172.30.0.11:8080"}, {"unexpected": READ_TOKEN}, {"authorization_ref": "bad ref"},
            {"account_id": "../bad"}, {"zone_id": "bad"}, {"tunnel_id": "bad"},
            {"hostname": "*.example.test"}, {"hostname": "example.test"}, {"hostname": "example.test.evil.test"},
            {"hostname": "APP.example.test"}, {"hostname": "bad..example.test"},
            {"trusted_proxy_origin": None}, {"trusted_proxy_origin": "https://example.test:443"},
            {"trusted_proxy_origin": "http://8.8.8.8:80"}, {"trusted_proxy_origin": "http://0.0.0.0:80"},
            {"trusted_proxy_origin": "http://user:secret@hotpot:8080"},
            {"trusted_proxy_origin": "http://hotpot"}, {"trusted_proxy_origin": "http://hotpot:80/"},
            {"trusted_proxy_origin": "http://hotpot:bad"}, {"trusted_proxy_origin": "http://HOTPoT:80"},
            {"trusted_proxy_origin": "http://localhost:80"}, {"trusted_proxy_origin": "http://8:80"},
            {"trusted_proxy_origin": "http://[0:0:0:0:0:0:0:1]:8080"},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(cf.CloudflarePlanError):
                cf.plan_route(fake.client(), target() | mutation)
        self.assertFalse(fake.calls)
        self.assertEqual(cf._origin("http://hotpot-core:8080"), "http://hotpot-core:8080")
        self.assertEqual(cf._origin("http://[::1]:8080"), "http://[::1]:8080")
        with self.assertRaises(cf.CloudflarePlanError):
            cf.plan_route(None, target())

    def test_provider_response_and_scope_rejections(self):
        cases = [
            (ZONE_PATH, b"invalid-json"), (ZONE_PATH, b'{"x":1,"x":2}'),
            (ZONE_PATH, b"x" * (cf.LIMIT + 1)), (ZONE_PATH, {"success": False, "errors": ["secret"]}),
            (ZONE_PATH, envelope([{"name": "wrong.example.test"}])),
            (ZONE_PATH, envelope([{"id": ZONE, "name": ZONE_NAME, "account": {"id": ACCOUNT}, "status": "unknown"}])),
            (ZONE_PATH, envelope([{"id": ZONE, "name": ZONE_NAME, "account": {"id": "f" * 32}, "status": "active"}])),
            (TUNNEL_PATH, envelope([{"id": TUNNEL, "deleted_at": "yesterday"}])),
            (TUNNEL_PATH, envelope([{"id": TUNNEL, "config_src": "local", "status": "healthy"}])),
            (TUNNEL_PATH, envelope([{"id": TUNNEL, "config_src": "unknown", "status": "unknown"}])),
            (INGRESS_PATH, {"success": True, "result": {}}),
            (INGRESS_PATH, {"success": True, "result": {"config": {"ingress": []}}}),
            (INGRESS_PATH, {"success": True, "result": {"config": {"ingress": [{"service": 7}]}}}),
            (INGRESS_PATH, {"success": True, "result": {"config": {"ingress": [{"hostname": 7, "service": ORIGIN}]}}}),
            (INGRESS_PATH, {"success": True, "result": {"config": {"ingress": [{"hostname": HOST, "path": 7, "service": ORIGIN}]}}}),
            (DNS_PATH, envelope([cname() | {"name": "other.example.test"}])),
            (DNS_PATH, envelope([cname(), cname()])),
        ]
        for path, response in cases:
            fake = FakeTransport()
            fake.responses[path] = response
            with self.subTest(path=path, response=type(response)), self.assertRaises(cf.CloudflarePlanError) as error:
                cf.plan_route(fake.client(), target())
            self.assertNotIn("secret", str(error.exception))
        for path in (ZONE_PATH, TUNNEL_PATH):
            fake = FakeTransport()
            fake.responses[path]["result"] *= 2
            fake.responses[path]["result_info"]["count"] = 2
            fake.responses[path]["result_info"]["total_count"] = 2
            with self.assertRaises(cf.CloudflarePlanError):
                cf.plan_route(fake.client(), target())

    def test_pagination_bounds_and_empty(self):
        fake = FakeTransport()
        fake.responses[DNS_PATH] = envelope([], total_pages=0, total_count=0)
        self.assertEqual(cf.plan_route(fake.client(), target()).dns_action, "propose-create-proxied-cname")
        records = [cname() | {"id": f"{i:032x}"} for i in range(51)]
        fake.responses[DNS_PATH] = [envelope(records[:50], total_pages=2, total_count=51),
                                    envelope(records[50:], page=2, total_pages=2, total_count=51)]
        self.assertEqual(len(fake.client().dns(ZONE, HOST)), 51)
        for response in [
            envelope([], total_pages=11), envelope([], page=2), envelope([cname()], total_pages=2),
            envelope([cname()], total_pages=0), envelope([cname()], total_count=2),
            envelope([cname()]) | {"result_info": None},
            envelope([cname()]) | {"result_info": {"page": 1, "total_pages": 1, "count": 2}},
            [envelope(records[:50], total_pages=2, total_count=51),
             envelope(records[50:], page=2, total_pages=3, total_count=51)],
        ]:
            fake.responses[DNS_PATH] = response
            with self.assertRaises(cf.CloudflarePlanError):
                fake.client().dns(ZONE, HOST)
        tunnel_rows = [{"id": str(UUID(int=i)), "config_src": "cloudflare", "status": "inactive"}
                       for i in range(51)]
        fake.responses[TUNNEL_PATH] = [envelope(tunnel_rows[:50], total_pages=2, total_count=51),
                                       envelope(tunnel_rows[50:], page=2, total_pages=2, total_count=51)]
        self.assertEqual(len(fake.client().tunnels(ACCOUNT)), 51)

    def test_transport_safety(self):
        with self.assertRaises(cf.CloudflarePlanError):
            cf.ReadClient("secret", None)
        def broken(*args):
            raise RuntimeError("secret")
        with self.assertRaises(cf.CloudflarePlanError) as error:
            cf.ReadClient(READ_TOKEN, broken).zones(ZONE_NAME)
        self.assertNotIn("secret", str(error.exception))
        fake = FakeTransport()
        with self.assertRaises(cf.CloudflarePlanError):
            fake.client()._get(TUNNEL_PATH + f"/{TUNNEL}/token")
        self.assertFalse(fake.calls)
