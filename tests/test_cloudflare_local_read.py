from io import BytesIO, StringIO, TextIOWrapper
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scripts import cloudflare_local_read as local
from scripts import cloudflare_route_plan as cf
from test_cloudflare_route_plan import target, READ_TOKEN, ZONE_NAME, ACCOUNT, TUNNEL, ZONE, HOST

HEADERS = {"Authorization": "Bearer " + READ_TOKEN, "Accept": "application/json"}
ZONE_URL = cf.API + f"/zones?name={ZONE_NAME}&page=1&per_page=50"
CONFIG_URL = cf.API + f"/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations"


class LocalReadTests(unittest.TestCase):
    def test_approval_and_scope(self):
        spec = target()
        digest = local.read_scope_digest(spec)
        with self.assertRaises(cf.CloudflarePlanError):
            local.ScopedReadTransport(spec, "wrong")
        transport = local.ScopedReadTransport(spec, digest)
        with patch.object(local, "_bounded_request", return_value=b"fixture") as request:
            for url in (ZONE_URL, CONFIG_URL,
                        cf.API + f"/accounts/{ACCOUNT}/cfd_tunnel?is_deleted=false&page=2&per_page=50",
                        cf.API + f"/zones/{ZONE}/dns_records?name.exact={HOST}&page=1&per_page=50"):
                self.assertEqual(transport("GET", url, HEADERS), b"fixture")
            self.assertEqual(request.call_count, 4)
            for url in [
                "http://api.cloudflare.com/client/v4/zones",
                "https://api.cloudflare.com.evil.test/client/v4/zones",
                "https://user@api.cloudflare.com/client/v4/zones",
                ZONE_URL + "#fragment", CONFIG_URL + "?extra=1",
                ZONE_URL.replace("page=1", "page=99"), ZONE_URL + "&name=other.test",
                ZONE_URL.replace("name=example.test", "name=evil.test"),
                ZONE_URL.replace("per_page=50", "per_page=5000"),
                ZONE_URL.replace("name=example.test", "bad"),
                cf.API + f"/zones/{'f' * 32}/dns_records?name.exact={HOST}&page=1&per_page=50",
                cf.API + f"/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token",
                "x" * 4097,
            ]:
                with self.subTest(url=url[:60]), self.assertRaises(cf.CloudflarePlanError):
                    transport("GET", url, HEADERS)
            with self.assertRaises(cf.CloudflarePlanError):
                transport("POST", CONFIG_URL, HEADERS)
            for headers in [{}, HEADERS | {"X-Token": "secret"},
                            HEADERS | {"Authorization": "Bearer secret"},
                            HEADERS | {"Accept": "*/*"}]:
                with self.assertRaises(cf.CloudflarePlanError):
                    transport("GET", CONFIG_URL, headers)
            self.assertEqual(request.call_count, 4)
        local._headers(HEADERS | {"Content-Type": "application/json"}, body=True)
        with self.assertRaises(cf.CloudflarePlanError):
            local._headers(HEADERS, body=True)

    def test_private_token_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = root / "token"
            token.write_text(READ_TOKEN + "\n", encoding="ascii")
            token.chmod(0o600)
            self.assertEqual(local.read_token_file(str(token)), READ_TOKEN)
            token.chmod(0o400)
            self.assertEqual(local.read_token_file(str(token)), READ_TOKEN)
            token.chmod(0o644)
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(token))
            token.chmod(0o600)
            link = root / "link"
            link.symlink_to(token)
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(link))
            link.unlink()
            os.link(token, link)
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(token))
            link.unlink()
            directory = root / "alias"
            directory.symlink_to(root, target_is_directory=True)
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(directory / "token"))
            for value in ("relative", str(root / ".." / "other"), "//tmp/token"):
                with self.assertRaises(cf.CloudflarePlanError):
                    local.read_token_file(value)
            token.write_text("!" * 20, encoding="ascii")
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(token))
            token.write_bytes(b"\xff" * 20)
            with self.assertRaises(cf.CloudflarePlanError):
                local.read_token_file(str(token))
            token.write_text(READ_TOKEN, encoding="ascii")
            with patch.object(local.os, "read", return_value=b"changed"):
                with self.assertRaises(cf.CloudflarePlanError):
                    local.read_token_file(str(token))

    def test_tls_request_mock_and_no_redirect(self):
        for status, declared, data, success in [
            (200, "7", b"fixture", True), (200, None, b"ok", True),
            (302, "7", b"fixture", False), (401, "7", b"fixture", False),
            (200, str(cf.LIMIT + 1), b"fixture", False),
            (200, "bad", b"fixture", False), (200, None, b"x" * (cf.LIMIT + 1), False),
            (200, None, b"", False),
        ]:
            with patch.object(local.ssl, "create_default_context") as context, patch.object(
                    local.http.client, "HTTPSConnection") as constructor:
                connection = constructor.return_value
                response = connection.getresponse.return_value
                response.status = status
                response.getheader.return_value = declared
                response.read.return_value = data
                if success:
                    self.assertEqual(local._https_request("GET", "/client/v4/zones", HEADERS, None), data)
                else:
                    with self.assertRaises(cf.CloudflarePlanError):
                        local._https_request("GET", "/client/v4/zones", HEADERS, None)
                constructor.assert_called_once_with("api.cloudflare.com", 443,
                                                    timeout=local.IO_SECONDS,
                                                    context=context.return_value)
                connection.request.assert_called_once_with("GET", "/client/v4/zones",
                                                          body=None, headers=HEADERS)
                connection.close.assert_called_once()

    def test_bounded_worker(self):
        for error in (False, True):
            send = MagicMock()
            with patch.object(local, "_https_request", side_effect=RuntimeError("secret") if error else None,
                              return_value=b"ok"):
                local._worker(send, "GET", "/client/v4/zones", HEADERS, None)
            send.send_bytes.assert_called_once_with(b"" if error else b"ok")
            send.close.assert_called_once()
        for case in ("success", "timeout", "empty", "pipe-error", "stubborn"):
            context, recv, send, process = (MagicMock() for _ in range(4))
            context.Pipe.return_value = (recv, send)
            context.Process.return_value = process
            process.pid = 123
            process.is_alive.side_effect = ([True, True] if case == "stubborn" else [False, False])
            recv.poll.return_value = case not in ("timeout", "stubborn")
            recv.recv_bytes.return_value = b"" if case == "empty" else b"ok"
            if case == "pipe-error":
                recv.recv_bytes.side_effect = EOFError("secret")
            with patch.object(local.multiprocessing, "get_context", return_value=context):
                if case == "success":
                    self.assertEqual(local._bounded_request("GET", "/client/v4/zones", HEADERS), b"ok")
                else:
                    with self.assertRaises(cf.CloudflarePlanError) as error:
                        local._bounded_request("GET", "/client/v4/zones", HEADERS)
                    self.assertNotIn("secret", str(error.exception))
            process.start.assert_called_once()
            recv.poll.assert_called_once_with(local.REQUEST_SECONDS)
            if case == "stubborn":
                process.terminate.assert_called_once()
                process.kill.assert_called_once()
            process.close.assert_called_once()

    def test_cli_plan_only_then_explicit_read(self):
        spec = target()
        approved = local.read_scope_digest(spec)
        data = json.dumps(spec).encode()
        for payload, argv, code in [
            (data, ["read"], 2),
            (data, ["read", "--approve-read-sha256", approved, "--read-token-file", "/fixture/token"], 0),
            (b"{bad", ["read"], 1), (b"x" * (local.PLAN_LIMIT + 1), ["read"], 1),
        ]:
            with patch("sys.argv", argv), patch("sys.stdin", TextIOWrapper(BytesIO(payload))), patch(
                    "sys.stdout", StringIO()) as out, patch.object(
                    local, "read_token_file", return_value=READ_TOKEN) as read, patch.object(
                    local, "plan_route") as plan:
                plan.return_value.redacted_summary = {"status": "proposal-only"}
                self.assertEqual(local.main(), code)
                self.assertNotIn(READ_TOKEN, out.getvalue())
                self.assertEqual(read.call_count, int(code == 0))
                self.assertEqual(plan.call_count, int(code == 0))
