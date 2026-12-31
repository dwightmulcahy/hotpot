import asyncio
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from multidict import CIMultiDict

from dashboard import main, split_status as status


MIXED = """
schema_version = 2
[[apps]]
id = "example-lan"
profiles = ["generic"]
[apps.dashboard]
url = "http://192.0.2.10:8120"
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
dashboard_url = "http://192.0.2.10:8120"
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
listener_address = "192.0.2.10"
listener_port = 8120
[[apps.deployment.desired.ingress_cores]]
id = "example-public"
service = "gateway-public"
dashboard_url = "http://172.21.0.5:8080"
collector_token_file = "/run/secrets/example-public/collector"
policy_token_file = "/run/secrets/example-public/policy"
listener_address = "172.21.0.5"
listener_port = 8080
"""


def env():
    return {status.FLAG: "true", "HOTPOT_APP_REGISTRY": "/example/registry.toml",
            "HOTPOT_DASHBOARD_TOKEN": "viewer-token"}


def settings():
    with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
            status, "read_scoped_token", side_effect=["lan-collector", "public-collector"]):
        return status.load_status_settings()


def reply(binding, healthy=True):
    return {"instance_id": binding.instance_id, "healthy": healthy,
            "stats": {"proxied": 7, "tarpits_active": 1, "private": "SECRET"},
            "upstream": "private-upstream-metadata",
            "deployment": {"instance_id": binding.instance_id,
                "config": {"bind": binding.bind, "port": binding.port,
                           "upstream": f"{binding.upstream_protocol}://{binding.upstream_host}:{binding.upstream_port}",
                           "client_ip_mode": binding.client_ip_mode, "trusted_proxy_cidrs": list(binding.trusted_proxy_cidrs)},
                "secret_sources": {"admin_token": "unset", "collector_token": "registry-file", "policy_token": "registry-file"}}}


class StatusConfigurationTests(unittest.TestCase):
    def test_exact_per_core_collector_scope(self):
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                status, "read_scoped_token", side_effect=["lan-collector", "public-collector"]) as read:
            resolved = status.load_status_settings()
        self.assertTrue(all(source.binding.application_id == "example-lan" for source in resolved.sources))
        self.assertEqual([source.binding.instance_id for source in resolved.sources], ["example-lan", "example-public"])
        self.assertEqual([call.args[0] for call in read.call_args_list], [
            "/run/secrets/example-lan/collector", "/run/secrets/example-public/collector"])
        text = repr(resolved)
        self.assertNotIn("viewer-token", text)
        self.assertNotIn("lan-collector", text)

    def test_reject_global_fallbacks_and_invalid_configuration(self):
        mutations = [(key, "DO-NOT-ECHO") for key in status.FORBIDDEN]
        mutations += [(status.FLAG, "invalid"), ("HOTPOT_DASHBOARD_BIND", "0.0.0.0"),
                      ("HOTPOT_DASHBOARD_PORT", "0"), ("HOTPOT_DASHBOARD_PORT", "bogus"),
                      ("HOTPOT_APP_REGISTRY", ""), ("HOTPOT_CLOUDFLARE_ENFORCEMENT_ENABLED", "true"),
                      ("HOTPOT_DASHBOARD_NOTIFICATIONS_ENABLED", "true")]
        for key, value in mutations:
            with self.subTest(key=key), patch.dict(os.environ, {**env(), key: value}, clear=True), patch.object(
                    status, "read_scoped_token") as read:
                with self.assertRaises(RuntimeError):
                    status.load_status_settings()
                read.assert_not_called()
        for raw in (b"x" * (status.MAX_REGISTRY + 1), b"bad = invalid",
                    b'[[apps]]\nid="legacy"\n[apps.dashboard]\nurl="http://legacy:80"\n',
                    MIXED.replace("http://172.21.0.5:8080", "http://gateway-public:18081").encode()):
            with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(raw)), patch.object(
                    status, "read_scoped_token") as read:
                with self.assertRaises(RuntimeError):
                    status.load_status_settings()
                read.assert_not_called()
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", side_effect=OSError()), self.assertRaises(RuntimeError):
            status.load_status_settings()
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                status, "MAX_CORES", 1), self.assertRaisesRegex(RuntimeError, "count limit"):
            status.load_status_settings()
        for viewer, tokens in (("viewer token", ["a", "b"]), ("viewer-token", ["viewer-token", "other"]),
                               ("viewer-token", ["same", "same"])):
            with patch.dict(os.environ, {**env(), "HOTPOT_DASHBOARD_TOKEN": viewer}, clear=True), patch(
                    "pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                    status, "read_scoped_token", side_effect=tokens), self.assertRaises(RuntimeError):
                status.load_status_settings()

    def test_actual_dashboard_main_routes_opt_in_only(self):
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                status, "read_scoped_token", side_effect=["lan-collector", "public-collector"]), patch.object(main.sys, "argv", ["dashboard"]), patch.object(
                main, "run_preflight") as legacy_preflight, patch.object(main, "build_app") as legacy_build, patch.object(status.web, "run_app") as run:
            main.main()
            app = run.call_args.args[0]
            self.assertEqual(run.call_args.kwargs, {"host": "127.0.0.1", "port": 19090, "access_log": None})
            self.assertEqual({(route.method, route.resource.canonical) for route in app.router.routes()},
                             {("GET", "/health"), ("GET", "/api/v1/split-status")})
            legacy_preflight.assert_not_called()
            legacy_build.assert_not_called()
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                status, "read_scoped_token", side_effect=["lan-collector", "public-collector"]), patch.object(
                main.sys, "argv", ["dashboard", "--check-config"]), redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as failure:
            main.main()
        self.assertEqual(failure.exception.code, 0)
        self.assertFalse(json.loads(output.getvalue())["actions_enabled"])
        with patch.dict(os.environ, {**env(), "HOTPOT_ADMIN_TOKEN": "SECRET"}, clear=True), patch.object(
                main.sys, "argv", ["dashboard", "--check-config"]), redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as failure:
            main.main()
        self.assertEqual(failure.exception.code, 2)
        self.assertNotIn("SECRET", output.getvalue())
        with patch.dict(os.environ, {**env(), status.FLAG: "bad"}, clear=True), patch.object(
                main.sys, "argv", ["dashboard"]), self.assertRaisesRegex(RuntimeError, "configuration invalid"):
            main.main()
        with patch.dict(os.environ, {}, clear=True), patch.object(main.sys, "argv", ["dashboard"]), patch.object(
                main, "run_preflight", return_value={"ok": True}) as check, patch.object(main, "build_app", return_value="legacy"), patch.object(main.web, "run_app") as run:
            main.main()
            check.assert_called_once_with(check_bind=False)
            run.assert_called_once_with("legacy", host="127.0.0.1", port=19090, access_log=None)


class StatusReadOnlyTests(unittest.IsolatedAsyncioTestCase):
    async def test_grouping_exact_status_and_redaction(self):
        resolved = settings()
        async def fetch(source):
            if source.binding.ingress == "lan":
                self.assertEqual(source.collector_token, "lan-collector")
                return reply(source.binding)
            self.assertEqual(source.collector_token, "public-collector")
            return reply(source.binding, False)
        result = await status.collect_grouped(resolved, fetch)
        self.assertEqual(len(result["applications"]), 1)
        cores = result["applications"][0]["cores"]
        self.assertEqual([core["status"] for core in cores], ["healthy", "unhealthy"])
        self.assertNotIn("SECRET", str(result))
        self.assertNotIn("private-upstream", str(result))
        self.assertFalse(result["actions_enabled"])
        self.assertEqual(result["protection"], "unverified")
        binding = resolved.sources[0].binding
        for raw, expected in (({"instance_id": "other"}, "identity-mismatch"),
                              ({"instance_id": binding.instance_id}, "configuration-mismatch")):
            self.assertEqual(status.normalize_status(binding, raw)["status"], expected)
        raw = reply(binding)
        raw["deployment"]["instance_id"] = "other"
        self.assertEqual(status.normalize_status(binding, raw)["status"], "identity-mismatch")
        for key, value in (("bind", "0.0.0.0"), ("trusted_proxy_cidrs", "wide")):
            raw = reply(binding)
            raw["deployment"]["config"][key] = value
            self.assertEqual(status.normalize_status(binding, raw)["status"], "configuration-mismatch")
        raw = reply(binding)
        raw["deployment"]["secret_sources"]["admin_token"] = "environment"
        self.assertEqual(status.normalize_status(binding, raw)["status"], "configuration-mismatch")
        raw = reply(binding)
        raw["healthy"] = "true"
        self.assertEqual(status.normalize_status(binding, raw)["status"], "unavailable")
        raw = reply(binding)
        raw["stats"]["proxied"] = -1
        self.assertEqual(status.normalize_status(binding, raw)["status"], "unavailable")
        async def fail(_source):
            raise RuntimeError("SECRET")
        result = await status.collect_grouped(resolved, fail)
        self.assertNotIn("SECRET", str(result))
        self.assertTrue(all(core["status"] == "unavailable" for core in result["applications"][0]["cores"]))

    async def test_fixed_get_no_redirect_and_bounded_payload(self):
        source = settings().sources[0]
        async def chunks(data):
            yield data
        def client_for(data=b'{"ok":true}', code=200, encoding="identity", content_type="application/json"):
            response = SimpleNamespace(status=code, headers={"Content-Encoding": encoding}, content_type=content_type,
                                       content=SimpleNamespace(iter_chunked=lambda _size: chunks(data)))
            context = MagicMock()
            context.__aenter__ = AsyncMock(return_value=response)
            context.__aexit__ = AsyncMock(return_value=False)
            return SimpleNamespace(get=MagicMock(return_value=context))
        client = client_for()
        self.assertEqual(await status.fetch_status(client, source), {"ok": True})
        client.get.assert_called_once_with(source.binding.dashboard_url + "/_hotpot/status",
            headers={"Authorization": "Bearer lan-collector", "Accept": "application/json", "Accept-Encoding": "identity"},
            allow_redirects=False)
        for client in (client_for(code=302), client_for(encoding="gzip"), client_for(content_type="text/html"),
                       client_for(data=b"x" * (status.MAX_STATUS+1)), client_for(data=b'{"x":1,"x":2}')):
            with self.assertRaises(ValueError):
                await status.fetch_status(client, source)

    async def test_auth_and_no_action_routes(self):
        resolved = settings()
        auth = aiohttp.BasicAuth("viewer", "viewer-token").encode()
        async def fetch(source):
            return reply(source.binding)
        app = status.build_status_app(resolved, fetch=fetch)
        route = next(route for route in app.router.routes() if route.resource.canonical == "/api/v1/split-status")
        for header in ("", "Malformed", aiohttp.BasicAuth("viewer", "wrong").encode()):
            request = make_mocked_request("GET", "/api/v1/split-status", headers={"Authorization": header}, app=app)
            with self.assertRaises(web.HTTPUnauthorized):
                await route.handler(request)
        self.assertFalse(status._authorized(SimpleNamespace(headers=CIMultiDict([
            ("Authorization", auth), ("Authorization", auth)])), resolved.viewer_token))
        request = make_mocked_request("GET", "/api/v1/split-status", headers={"Authorization": auth}, app=app)
        response = await route.handler(request)
        self.assertEqual(json.loads(response.text)["mode"], "status-only")
        health = next(route for route in app.router.routes() if route.resource.canonical == "/health")
        self.assertEqual(json.loads((await health.handler(request)).text), {"healthy": True})
        match = await app.router.resolve(make_mocked_request("POST", "/api/v1/split-status", app=app))
        self.assertIsInstance(match.http_exception, web.HTTPMethodNotAllowed)
        match = await app.router.resolve(make_mocked_request("POST", "/api/v1/manual-response/apply", app=app))
        self.assertIsInstance(match.http_exception, web.HTTPNotFound)

    async def test_busy_and_default_client_isolated(self):
        resolved = settings()
        auth = aiohttp.BasicAuth("viewer", "viewer-token").encode()
        released, entered = asyncio.Event(), asyncio.Event()
        async def slow(source):
            entered.set()
            await released.wait()
            return reply(source.binding)
        app = status.build_status_app(resolved, fetch=slow)
        route = next(route for route in app.router.routes() if route.resource.canonical == "/api/v1/split-status")
        request = make_mocked_request("GET", "/api/v1/split-status", headers={"Authorization": auth}, app=app)
        pending = asyncio.create_task(route.handler(request))
        await entered.wait()
        try:
            with self.assertRaises(web.HTTPServiceUnavailable):
                await route.handler(request)
        finally:
            released.set()
            await pending
        app = status.build_status_app(resolved)
        route = next(route for route in app.router.routes() if route.resource.canonical == "/api/v1/split-status")
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value="synthetic-client")
        context.__aexit__ = AsyncMock(return_value=False)
        async def fake_fetch(_client, source):
            return reply(source.binding)
        with patch.object(status.aiohttp, "ClientSession", return_value=context) as session, patch.object(
                status, "fetch_status", side_effect=fake_fetch):
            await route.handler(request)
            self.assertFalse(session.call_args.kwargs["trust_env"])
            self.assertFalse(session.call_args.kwargs["auto_decompress"])


if __name__ == "__main__":
    unittest.main()
