import hmac
import tempfile
from tmp_cleanup import cleanup_tempdir
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from hotpot.app import HOTPOT_APP_KEY
from hotpot.config import Settings
from hotpot.policy_runtime import build_app


class ProductionHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.upstream_requests = []

        async def upstream(request):
            if request.headers.get("Upgrade", "").lower() == "websocket":
                ws = web.WebSocketResponse()
                await ws.prepare(request)
                await ws.send_json(dict(request.headers))
                await ws.close()
                return ws
            body = await request.read()
            self.upstream_requests.append(
                {
                    "method": request.method,
                    "path": request.path_qs,
                    "host": request.headers.get("Host"),
                    "xff": request.headers.get("X-Forwarded-For"),
                    "xfp": request.headers.get("X-Forwarded-Proto"),
                    "body": body,
                    "headers": dict(request.headers),
                }
            )
            return web.Response(text="ok")

        upstream_app = web.Application()
        upstream_app.router.add_route("*", "/{tail:.*}", upstream)
        self.upstream_server = TestServer(upstream_app)
        await self.upstream_server.start_server()

        root = Path(__file__).resolve().parents[1]
        self.settings = Settings(
            bind="127.0.0.1",
            port=8080,
            upstream=str(self.upstream_server.make_url("/")).rstrip("/"),
            data_dir=Path(self.tmp.name),
            profiles_dir=root / "profiles",
            enabled_profiles=("wordpress", "secrets", "git", "php", "generic"),
            max_request_body=32,
            upstream_timeout=10,
            client_ip_mode="direct",
            trusted_proxy_cidrs=(),
            tarpit_enabled=False,
            tarpit_max_concurrent=2,
            tarpit_initial_delay=0,
            tarpit_chunk_delay=0.01,
            tarpit_max_seconds=0.02,
            tarpit_escalated_max_seconds=0.05,
            admin_token="test-secret",
            allow_cidrs=(),
            retention_days=30,
            attacker_retention_days=90,
            housekeeping_interval_seconds=21600,
            notify_min_level=3,
            notify_cooldown_seconds=3600,
            notify_webhook_url=None,
            notify_webhook_bearer=None,
            smtp_host=None,
            smtp_port=587,
            smtp_starttls=True,
            smtp_username=None,
            smtp_password=None,
            smtp_from=None,
            smtp_to=(),
            instance_id="prod-test",
            instance_name="Production Test",
        )
        self.env = patch.dict(
            "os.environ",
            {
                "HOTPOT_PRESERVE_HOST": "true",
                "HOTPOT_IPVERSE_ENABLED": "false",
                "HOTPOT_EVENT_RATE_LIMIT_PER_MINUTE": "1",
                "HOTPOT_EVENT_RATE_LIMIT_BURST": "1",
                "HOTPOT_VERSION": "v9.9.9",
                "HOTPOT_GIT_SHA": "0123456789abcdef",
                "HOTPOT_BUILD_DATE": "2026-10-06T16:00:00Z",
            },
        )
        self.env.start()
        self.server = TestServer(build_app(self.settings))
        self.client = TestClient(self.server)
        await self.client.start_server()
        self.upstream_requests.clear()  # discard the startup readiness probe

    async def asyncTearDown(self):
        await self.client.close()
        await self.upstream_server.close()
        self.env.stop()
        cleanup_tempdir(self.tmp)

    async def test_untrusted_forwarded_proto_is_ignored_and_host_is_preserved(self):
        response = await self.client.get(
            "/hello",
            headers={"Host": "example.test", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(len(self.upstream_requests), 1)
        upstream = self.upstream_requests[0]
        self.assertEqual(upstream["host"], "example.test")
        self.assertEqual(upstream["xfp"], "http")
        self.assertEqual(upstream["xff"], "127.0.0.1")

    async def test_proxy_identity_headers_are_reconstructed(self):
        from multidict import CIMultiDict
        from hotpot.network import Allowlist, ClientIPResolver, CLOUDFLARE_WORKER_SHARED_IP

        headers = {
            "CF-Connecting-IP": "203.0.113.1", "True-Client-IP": "203.0.113.1",
            "CF-Worker": "evil.example", "X-Forwarded-For": "203.0.113.1",
            "Forwarded": "for=203.0.113.1", "X-Forwarded-Port": "443",
            "X-Forwarded-Proto": "https", "X-Original-IP": "203.0.113.1",
            "X-Forwarded-Host": "evil.example", "Host": "example.test",
        }
        response = await self.client.get("/hello", headers=headers)
        self.assertEqual(response.status, 200)
        observed = self.upstream_requests[-1]["headers"]
        for name in ("CF-Connecting-IP", "True-Client-IP", "CF-Worker", "Forwarded",
                     "X-Forwarded-Port", "X-Original-IP"):
            self.assertNotIn(name, observed)
        self.assertEqual(observed["X-Real-IP"], "127.0.0.1")
        self.assertEqual(observed["X-Forwarded-Host"], "example.test")
        self.assertEqual(observed["Host"], "example.test")
        hotpot = self.server.app[HOTPOT_APP_KEY]
        hotpot.client_ips = ClientIPResolver("cloudflare", ("127.0.0.1/32",))
        headers["CF-Connecting-IP"] = CLOUDFLARE_WORKER_SHARED_IP
        response = await self.client.get("/hello", headers=headers)
        self.assertEqual(response.status, 200)
        observed = self.upstream_requests[-1]["headers"]
        self.assertEqual(observed["CF-Connecting-IP"], CLOUDFLARE_WORKER_SHARED_IP)
        self.assertEqual(observed["CF-Worker"], "evil.example")
        self.assertEqual(observed["X-Forwarded-Proto"], "https")
        duplicate = CIMultiDict(headers)
        duplicate.add("CF-Connecting-IP", "203.0.113.2")
        hotpot.allowlist = Allowlist(("127.0.0.1/32",))
        before = len(self.upstream_requests)
        response = await self.client.get("/.env", headers=duplicate)
        self.assertEqual(response.status, 400)
        self.assertEqual(len(self.upstream_requests), before)
        duplicate = CIMultiDict(headers)
        duplicate.add("X-Forwarded-Proto", "http")
        response = await self.client.get("/hello", headers=duplicate)
        self.assertEqual(response.status, 200)
        self.assertEqual(self.upstream_requests[-1]["xfp"], "http")

    async def test_cloudflare_access_and_connection_nomination(self):
        from multidict import CIMultiDict
        from hotpot.network import ClientIPResolver

        claims = {"CF-Connecting-IP": "192.0.2.1",
                  "CF-Access-Jwt-Assertion": "synthetic.assertion.fixture",
                  "CF-Access-Authenticated-User-Email": "fixture@example.invalid",
                  "CF-Access-Client-Secret": "synthetic-secret-fixture",
                  "X-Forwarded-Proto": "https"}
        await self.client.get("/hello", headers=claims)
        observed = self.upstream_requests[-1]["headers"]
        self.assertFalse(any(name.lower().startswith("cf-access-") for name in observed))
        hotpot = self.server.app[HOTPOT_APP_KEY]
        hotpot.client_ips = ClientIPResolver("cloudflare", ("127.0.0.1/32",))
        await self.client.get("/hello", headers=claims)
        observed = self.upstream_requests[-1]["headers"]
        self.assertEqual(observed["CF-Access-Jwt-Assertion"], "synthetic.assertion.fixture")
        self.assertNotIn("CF-Access-Client-Secret", observed)
        self.assertNotIn("CF-Access-Authenticated-User-Email", observed)
        for value in ("https,http", "gopher", ""):
            await self.client.get("/hello", headers={**claims, "X-Forwarded-Proto": value})
            self.assertEqual(self.upstream_requests[-1]["xfp"], "http")
        for value in ("synthetic.one.fixture,synthetic.two.fixture", ""):
            await self.client.get("/hello", headers={**claims, "CF-Access-Jwt-Assertion": value})
            self.assertNotIn("CF-Access-Jwt-Assertion", self.upstream_requests[-1]["headers"])
        duplicate = CIMultiDict(claims)
        duplicate.add("CF-Access-Jwt-Assertion", "synthetic.duplicate.fixture")
        await self.client.get("/hello", headers=duplicate)
        self.assertNotIn("CF-Access-Jwt-Assertion", self.upstream_requests[-1]["headers"])
        await self.client.get("/hello", headers={**claims,
                                                "Connection": "X-Forwarded-Proto, CF-Access-Jwt-Assertion"})
        self.assertNotIn("CF-Access-Jwt-Assertion", self.upstream_requests[-1]["headers"])
        self.assertEqual(self.upstream_requests[-1]["xfp"], "http")
        response = await self.client.get("/hello", headers={**claims,
                                                           "Connection": "CF-Connecting-IP"})
        self.assertEqual(response.status, 400)
        hotpot.client_ips = ClientIPResolver("x-forwarded-for", ("127.0.0.1/32",))
        await self.client.get("/hello", headers={**claims, "X-Forwarded-For": "192.0.2.1"})
        self.assertNotIn("CF-Access-Jwt-Assertion", self.upstream_requests[-1]["headers"])

    async def test_malformed_trusted_peer_cannot_match_dynamic_policy(self):
        from hotpot.network import ClientIPResolver

        hotpot = self.server.app[HOTPOT_APP_KEY]
        hotpot.client_ips = ClientIPResolver("cloudflare", ("127.0.0.1/32",))
        hotpot.policy.apply_snapshot({
            "schema_version": 1,
            "instance_id": self.settings.instance_id,
            "entries": [
                {"policy_id": "trusted-proxy", "kind": "allow_cidr", "value": "127.0.0.1/32"},
                {"policy_id": "known-client", "kind": "allow_cidr", "value": "192.0.2.1/32"},
            ],
        })
        allowed = await self.client.get("/.env", headers={"CF-Connecting-IP": "192.0.2.1"})
        self.assertEqual(allowed.status, 200)
        self.assertEqual(hotpot.stats["policy_allow_bypasses"], 1)
        before = len(self.upstream_requests)
        for claims in ({}, {"CF-Connecting-IP": "malformed"},
                       {"Connection": "CF-Connecting-IP", "CF-Connecting-IP": "192.0.2.1"}):
            response = await self.client.get("/.env", headers=claims)
            self.assertEqual(response.status, 400)
        self.assertEqual(len(self.upstream_requests), before)
        self.assertEqual(hotpot.stats["policy_allow_bypasses"], 1)

    async def test_websocket_uses_same_identity_boundary(self):
        async with self.client.ws_connect("/hello", headers={
            "CF-Connecting-IP": "192.0.2.8",
            "X-Forwarded-For": "192.0.2.8",
            "X-Forwarded-Proto": "https",
            "Forwarded": "for=192.0.2.8",
            "X-Original-IP": "192.0.2.8",
        }) as ws:
            observed = await ws.receive_json()
        self.assertNotIn("CF-Connecting-IP", observed)
        self.assertNotIn("Forwarded", observed)
        self.assertNotIn("X-Original-IP", observed)
        self.assertEqual(observed["X-Forwarded-For"], "127.0.0.1")
        self.assertEqual(observed["X-Forwarded-Proto"], "http")

        from aiohttp import WSServerHandshakeError
        from hotpot.network import ClientIPResolver
        self.server.app[HOTPOT_APP_KEY].client_ips = ClientIPResolver(
            "cloudflare", ("127.0.0.1/32",)
        )
        async with self.client.ws_connect("/hello", headers={
            "CF-Connecting-IP": "2001:db8::5",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "evil.example",
            "Host": "example.test",
        }) as ws:
            observed = await ws.receive_json()
        self.assertEqual(observed["X-Forwarded-For"], "2001:db8::5")
        self.assertEqual(observed["CF-Connecting-IP"], "2001:db8::5")
        self.assertEqual(observed["X-Forwarded-Proto"], "https")
        self.assertEqual(observed["X-Forwarded-Host"], "example.test")
        with self.assertRaises(WSServerHandshakeError) as error:
            await self.client.ws_connect("/hello", headers={"CF-Connecting-IP": "invalid"})
        self.assertEqual(error.exception.status, 400)

    async def test_chunked_unknown_length_body_is_rejected_at_streaming_limit(self):
        async def body():
            yield b"a" * 20
            yield b"b" * 20

        response = await self.client.post("/upload", data=body(), chunked=True)
        self.assertEqual(response.status, 413)
        hotpot = self.server.app[HOTPOT_APP_KEY]
        self.assertEqual(hotpot.stats["request_body_rejected"], 1)

    async def test_event_flood_is_suppressed_without_changing_response(self):
        first = await self.client.get("/.env")
        second = await self.client.get("/.env")
        self.assertEqual(first.status, 403)
        self.assertEqual(second.status, 403)

        hotpot = self.server.app[HOTPOT_APP_KEY]
        snapshot = await hotpot.store.dashboard_snapshot()
        self.assertEqual(snapshot["events"], 1)
        self.assertEqual(hotpot.stats["events_persisted_total"], 1)
        self.assertEqual(hotpot.stats["events_suppressed_total"], 1)

    async def test_admin_auth_uses_constant_time_compare(self):
        original = hmac.compare_digest
        with patch("hotpot.production.hmac.compare_digest", wraps=original) as compare:
            response = await self.client.get(
                "/_hotpot/status",
                headers={"Authorization": "Bearer test-secret"},
            )
        self.assertEqual(response.status, 200)
        compare.assert_called()
        self.assertEqual(compare.call_args.args, ("Bearer test-secret", "Bearer test-secret"))

        denied = await self.client.get(
            "/_hotpot/status",
            headers={"Authorization": "Bearer wrong-secret"},
        )
        self.assertEqual(denied.status, 401)

    async def test_readiness_prefers_head(self):
        hotpot = self.server.app[HOTPOT_APP_KEY]
        self.upstream_requests.clear()
        await hotpot.check_upstream()
        self.assertEqual(len(self.upstream_requests), 1)
        self.assertEqual(self.upstream_requests[0]["method"], "HEAD")
        self.assertEqual(hotpot.upstream_health["probe_method"], "HEAD")
        self.assertEqual(hotpot.upstream_health["body_read_limit"], 0)

    async def test_readiness_falls_back_to_bounded_get_when_head_unsupported(self):
        hotpot = self.server.app[HOTPOT_APP_KEY]
        with patch.object(
            hotpot, "_probe_upstream", new=AsyncMock(side_effect=[405, 200])
        ) as probe:
            await hotpot.check_upstream()
        self.assertEqual(probe.await_args_list[0].args, ("HEAD",))
        self.assertEqual(probe.await_args_list[1].args, ("GET",))
        self.assertTrue(hotpot.upstream_health["healthy"])
        self.assertEqual(hotpot.upstream_health["probe_method"], "GET")
        self.assertEqual(hotpot.upstream_health["body_read_limit"], 1024)

    async def test_status_exposes_build_identity_and_hardening_policy(self):
        response = await self.client.get(
            "/_hotpot/status",
            headers={"Authorization": "Bearer test-secret"},
        )
        self.assertEqual(response.status, 200)
        payload = await response.json()
        self.assertEqual(payload["version"], "v9.9.9")
        self.assertEqual(payload["git_sha"], "0123456789abcdef")
        self.assertTrue(payload["proxy"]["preserve_host"])
        self.assertEqual(payload["proxy"]["max_request_body"], 32)
        self.assertEqual(payload["event_persistence"]["burst"], 1)
        self.assertEqual(payload["upstream_health"]["probe_method"], "HEAD")


if __name__ == "__main__":
    unittest.main()
