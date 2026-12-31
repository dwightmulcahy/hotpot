from io import BytesIO, StringIO, TextIOWrapper
import json
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import patch

from scripts import observe_endpoint as probe


def plan():
    now = int(time.time())
    return {"schema": 1, "authorization_ref": "fixture-approved",
            "endpoint_ref": "fixture-endpoint", "snapshot": "a" * 64,
            "address": "127.0.0.1", "port": 8121,
            "protocol": "tcp", "host": None, "path": None,
            "issued_at": now - 1, "expires_at": now + 60}


class ProbeTests(unittest.TestCase):
    def test_validation(self):
        mutations = [
            {"schema": True}, {"snapshot": "not-digest"}, {"authorization_ref": "bad ref"},
            {"address": "example.com"}, {"address": "fe80::1%eth0"},
            {"address": "::"}, {"address": "::ffff:169.254.169.254"}, {"address": "224.0.0.1"}, {"address": "169.254.169.254"},
            {"address": "255.255.255.255"}, {"port": True}, {"port": 0},
            {"protocol": "udp"}, {"host": "unexpected"}, {"expires_at": 1},
            {"expires_at": int(time.time()) + 99999}, {"unknown": "secret"},
            {"protocol": "http-head", "host": "bad\r\n", "path": "/health"},
            {"protocol": "http-head", "host": "a..b", "path": "/health"},
            {"protocol": "http-head", "host": "example.test", "path": "//other"},
            {"protocol": "http-head", "host": "example.test", "path": "/health?secret=1"},
        ]
        for mutation in mutations:
            candidate = plan() | mutation
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                probe.plan_digest(candidate)

    def test_authorization_and_expiry(self):
        candidate = plan()
        with patch.object(probe.socket, "socket") as connect:
            self.assertEqual(probe.observe(candidate, None)["observation"], "authorization-required")
            approved = probe.plan_digest(candidate)
            candidate["port"] += 1
            self.assertEqual(probe.observe(candidate, approved)["observation"], "authorization-required")
            candidate["issued_at"] -= 120
            candidate["expires_at"] -= 120
            self.assertEqual(probe.observe(candidate, probe.plan_digest(candidate))["observation"],
                             "authorization-expired")
            connect.assert_not_called()

    def test_tcp_literal_no_dns_or_claimed_health(self):
        for address, family, expected in [("127.0.0.1", socket.AF_INET, ("127.0.0.1", 8121)),
                                           ("::1", socket.AF_INET6, ("::1", 8121, 0, 0))]:
            candidate = plan() | {"address": address}
            with patch.object(probe.socket, "socket") as sock, patch.object(
                    probe.socket, "getaddrinfo", side_effect=AssertionError("unexpected resolution")):
                result = probe.observe(candidate, probe.plan_digest(candidate))
                self.assertEqual(result["observation"], "tcp-connected")
                self.assertNotIn("passed", result)
                self.assertNotIn("verified", result)
                sock.assert_called_once_with(family, socket.SOCK_STREAM)
                sock.return_value.__enter__.return_value.connect.assert_called_once_with(expected)

    def test_error_observations(self):
        candidate = plan()
        for exception, name in [(ConnectionRefusedError("secret"), "connection-refused"),
                                (TimeoutError("secret"), "timeout"),
                                (OSError("secret"), "connection-unavailable")]:
            with patch.object(probe.socket, "socket") as sock:
                sock.return_value.__enter__.return_value.connect.side_effect = exception
                data = probe.observe(candidate, probe.plan_digest(candidate))
                self.assertEqual(data["observation"], name)
                self.assertNotIn("secret", json.dumps(data))
                self.assertNotIn("passed", data)
        with self.assertRaises(TimeoutError):
            probe._remaining(time.monotonic() - 1)

    def test_mock_https_verifies_certificate_and_no_redirects(self):
        candidate = plan() | {"protocol": "https-head", "host": "example.test",
                              "path": "/health", "port": 443}
        with patch.object(probe.socket, "socket") as sock, patch.object(
                probe.ssl, "create_default_context") as ssl_context, patch.object(
                probe.socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            context = ssl_context.return_value
            wrapped = context.wrap_socket.return_value.__enter__.return_value
            wrapped.recv.return_value = b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.5/\r\n"
            result = probe.observe(candidate, probe.plan_digest(candidate))
            self.assertEqual(result["status_code"], 302)
            self.assertNotIn("Location", json.dumps(result))
            self.assertNotIn("passed", result)
            context.wrap_socket.assert_called_once_with(
                sock.return_value.__enter__.return_value, server_hostname="example.test")
            wrapped.sendall.assert_called_once_with(
                b"HEAD /health HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n"
                b"User-Agent: hotpot-endpoint-check/1\r\n\r\n")
            context.wrap_socket.side_effect = ssl.SSLCertVerificationError("private")
            self.assertEqual(probe.observe(candidate, probe.plan_digest(candidate))["observation"],
                             "tls-unverified")

    def test_http_response_limits_and_malformed(self):
        candidate = plan() | {"protocol": "http-head", "host": "example.test", "path": "/health"}
        for raw in (b"", b"odd\r\n", b"x" * 1024):
            with patch.object(probe.socket, "socket") as sock:
                sock.return_value.__enter__.return_value.recv.return_value = raw
                result = probe.observe(candidate, probe.plan_digest(candidate))
                self.assertEqual(result["observation"], "invalid-http-response")

    def test_loopback_head_fixture(self):
        seen = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(2)
            candidate = plan() | {"protocol": "http-head", "host": "fixture.test",
                                  "path": "/health", "port": server.getsockname()[1]}

            def responder():
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(2)
                    seen.append(connection.recv(4096))
                    connection.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

            worker = threading.Thread(target=responder, daemon=True)
            worker.start()
            result = probe.observe(candidate, probe.plan_digest(candidate))
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result["status_code"], 204)
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].startswith(b"HEAD /health HTTP/1.1\r\n"))
        self.assertNotIn("passed", result)

    def test_cli_approval_and_redaction(self):
        candidate = plan()
        data = json.dumps(candidate).encode()
        digest = probe.plan_digest(candidate)
        for argv, payload, code in [
                (["probe"], data, 2),
                (["probe", "--authorize-endpoint-sha256", digest], data, 0),
                (["probe"], b'{"x":1,"x":2}', 2),
                (["probe"], b"x" * (probe.LIMIT + 1), 2)]:
            with patch("sys.argv", argv), patch("sys.stdin", TextIOWrapper(BytesIO(payload))), patch(
                    "sys.stdout", StringIO()) as out, patch.object(probe.socket, "socket"):
                self.assertEqual(probe.main(), code)
                self.assertNotIn("127.0.0.1", out.getvalue())
