import io
import json
import socket
import ssl
import struct
from threading import Thread
import unittest
from unittest.mock import MagicMock, patch

from hotpot.dns_diagnostics import DNSQuery, HTTPSProbe, Resolver, build_query
from hotpot import dns_transport as tr

NAME = "service.example.test"
DNS = Resolver("local", "dns", "192.0.2.53")
DOH = Resolver("secure", "doh", "https://dns.example.test/dns-query", "external")
WIRE = build_query(NAME, "A", 42)


class Pipe:
    def __init__(self, data=b""):
        self.data = data
        self.sent = []
        self.closed = False
    def settimeout(self, _):
        pass
    def sendall(self, data):
        self.sent.append(data)
    def recv(self, count):
        data, self.data = self.data[:count], self.data[count:]
        return data
    def close(self):
        self.closed = True
    def __enter__(self):
        return self
    def __exit__(self, *args):
        self.close()


def http(status=200, headers=b"", body=b""):
    return b"HTTP/1.1 " + str(status).encode() + b" Test\r\n" + headers + b"\r\n" + body


class TransportTest(unittest.TestCase):
    def test_numeric_connect(self):
        for address in (None, "not-ip", "0.0.0.0", "ff02::1", "fe80::1%eth0", "::ffff:192.0.2.9"):
            with self.assertRaises(ValueError):
                tr._numeric(address)
        for address, endpoint, family in (("192.0.2.53", ("192.0.2.53", 53), socket.AF_INET),
                                           ("2001:db8::53", ("2001:db8::53", 53, 0, 0), socket.AF_INET6)):
            with patch.object(tr.socket, "socket") as create:
                result = tr._connect(address, 53, tr.time.monotonic() + 5)
                create.assert_called_once_with(family, socket.SOCK_STREAM)
                result.connect.assert_called_once_with(endpoint)
        with patch.object(tr.socket, "socket") as create:
            create.return_value.connect.side_effect = OSError
            with self.assertRaises(OSError):
                tr._connect("192.0.2.1", 53, tr.time.monotonic() + 5)
            create.return_value.close.assert_called_once()
        with self.assertRaises(TimeoutError):
            tr._remaining(tr.time.monotonic() - 1)

    def test_dns_framing_and_socketpair(self):
        request = DNSQuery(NAME, "A", DNS, WIRE)
        reply = b"x" * 12
        pipe = Pipe(struct.pack("!H", len(reply)) + reply)
        with patch.object(tr, "_connect", return_value=pipe) as connect:
            self.assertEqual(tr._dns_tcp(request), reply)
            self.assertEqual(pipe.sent, [struct.pack("!H", len(WIRE)) + WIRE])
            self.assertEqual(connect.call_args.args[:2], (DNS.endpoint, 53))
            self.assertTrue(pipe.closed)
        for data in (b"", b"\x00\x01x", b"\x00\x0cshort"):
            with patch.object(tr, "_connect", return_value=Pipe(data)), self.assertRaises(ValueError):
                tr._dns_tcp(request)
        with self.assertRaises(ValueError):
            tr._dns_tcp(DNSQuery(NAME, "A", DNS, b"x" * 513))
        client, server = socket.socketpair()
        errors = []
        def fixture():
            try:
                with server:
                    server.settimeout(2)
                    received = b""
                    while len(received) < len(WIRE) + 2:
                        chunk = server.recv(512)
                        if not chunk:
                            raise RuntimeError("truncated local request")
                        received += chunk
                    if received != struct.pack("!H", len(WIRE)) + WIRE:
                        raise RuntimeError("incorrect local frame")
                    server.sendall(b"\x00\x0c")
                    server.sendall(reply)
            except Exception as exc:
                errors.append(exc)
        worker = Thread(target=fixture)
        worker.start()
        try:
            with patch.object(tr, "_connect", return_value=client):
                self.assertEqual(tr._dns_tcp(request), reply)
        finally:
            client.close()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])

    def test_tls_context(self):
        raw, wrapped = MagicMock(), MagicMock()
        for failure in (None, "wrap", "handshake"):
            raw.reset_mock()
            wrapped.reset_mock()
            with patch.object(tr, "_connect", return_value=raw), patch.object(tr.ssl, "SSLContext") as context:
                context.return_value.wrap_socket.return_value = wrapped
                if failure == "wrap":
                    context.return_value.wrap_socket.side_effect = ssl.SSLError
                if failure == "handshake":
                    wrapped.do_handshake.side_effect = ssl.SSLError
                if failure:
                    with self.assertRaises(ssl.SSLError):
                        tr._tls("192.0.2.1", NAME, tr.time.monotonic() + 5)
                else:
                    self.assertIs(tr._tls("192.0.2.1", NAME, tr.time.monotonic() + 5), wrapped)
                context.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
                self.assertEqual(context.return_value.minimum_version, ssl.TLSVersion.TLSv1_2)
                self.assertTrue(context.return_value.check_hostname)
                self.assertEqual(context.return_value.verify_mode, ssl.CERT_REQUIRED)
                context.return_value.load_default_certs.assert_called_once()
                self.assertEqual(context.return_value.wrap_socket.call_args.kwargs["server_hostname"], NAME)
                if failure == "wrap":
                    raw.close.assert_called_once()
                if failure == "handshake":
                    wrapped.close.assert_called_once()

    def test_doh_and_https(self):
        request = DNSQuery(NAME, "A", DOH, WIRE)
        headers = b"Content-Type: application/dns-message\r\nContent-Length: 12\r\n"
        pipe = Pipe(http(headers=headers, body=b"x" * 12))
        with patch.object(tr, "_tls", return_value=pipe) as tls:
            self.assertEqual(tr._doh(request, "192.0.2.1"), b"x" * 12)
            self.assertEqual(tls.call_args.args[:2], ("192.0.2.1", "dns.example.test"))
            self.assertIn(b"POST /dns-query HTTP/1.1", pipe.sent[0])
            self.assertTrue(pipe.sent[0].endswith(WIRE))
        for packet in (http(302, headers, b"x" * 12), http(200, b"Content-Type: text/html\r\n", b"wrong")):
            with patch.object(tr, "_tls", return_value=Pipe(packet)), self.assertRaises(ValueError):
                tr._doh(request, "192.0.2.1")
        with self.assertRaises(ValueError):
            tr._doh(DNSQuery(NAME, "A", Resolver("x", "doh", "https://dns.example.test/other"), WIRE), "192.0.2.1")
        pipe = Pipe(http(401))
        with patch.object(tr, "_tls", return_value=pipe) as tls:
            self.assertEqual(tr._https(HTTPSProbe(NAME), "192.0.2.1"), {"tls_verified": True, "status": 401})
            self.assertEqual(tls.call_args.args[:2], ("192.0.2.1", NAME))
            self.assertIn(b"HEAD / HTTP/1.1", pipe.sent[0])
        with self.assertRaises(ValueError):
            tr._https(HTTPSProbe(NAME, path="/other"), "192.0.2.1")

    def reader(self, data):
        return tr._Reader(Pipe(data), tr.time.monotonic() + 5)

    def test_http_framing(self):
        for malformed in (b"", b"bad\r\n\r\n", http(101),
                          http(headers=b"bad\r\n"), http(headers=b"A: \x01\r\n"),
                          http(headers=b"Content-Length: 2\r\nContent-Length: 2\r\n"),
                          b"x" * 8192):
            with self.subTest(malformed=malformed[:30]), self.assertRaises(ValueError):
                tr._headers(self.reader(malformed))
        for headers, body, expected in (
            ({b"content-length": b"3"}, b"abc", b"abc"),
            ({}, b"abc", b"abc"),
            ({b"transfer-encoding": b"chunked"}, b"1\r\na\r\n2\r\nbc\r\n0\r\n\r\n", b"abc"),
        ):
            self.assertEqual(tr._body(self.reader(body), headers, 3), expected)
        for headers, body in (
            ({b"content-encoding": b"gzip"}, b"abc"),
            ({b"transfer-encoding": b"gzip"}, b"abc"),
            ({b"transfer-encoding": b"chunked", b"content-length": b"3"}, b"abc"),
            ({b"content-length": b"4"}, b"abcd"), ({b"content-length": b"x"}, b""),
            ({b"content-length": b"3"}, b"ab"), ({}, b"abcd"),
            ({b"transfer-encoding": b"chunked"}, b"x\r\n"),
            ({b"transfer-encoding": b"chunked"}, b"4\r\nabcd\r\n"),
            ({b"transfer-encoding": b"chunked"}, b"1\r\naXX"),
            ({b"transfer-encoding": b"chunked"}, b"0\r\nXX"),
        ):
            with self.subTest(headers=headers, body=body), self.assertRaises(ValueError):
                tr._body(self.reader(body), headers, 3)
        with self.assertRaises(ValueError):
            tr._body(self.reader(b"1\r\na\r\n" * 1024), {b"transfer-encoding": b"chunked"}, 2048)
        reader = self.reader(b"a")
        reader.pending.extend(b"abc\r\n")
        with self.assertRaises(ValueError):
            reader.until(b"\r\n", 3)

    def test_cli_scope_and_redaction(self):
        config = {"hostname": NAME, "approved_hosts": [NAME],
                  "resolvers": [{"name": "local", "transport": "dns", "endpoint": "192.0.2.53", "role": "local", "address": None},
                                {"name": "secure", "transport": "doh", "endpoint": "https://dns.example.test/dns-query", "role": "external", "address": "192.0.2.54"}],
                  "https_address": "192.0.2.55"}
        def fake_wire(request):
            ident = struct.unpack_from("!H", request.wire)[0]
            return struct.pack("!6H", ident, 0x8183, 1, 0, 0, 0) + request.wire[12:]
        def invoke(args, value=config):
            out, err = io.StringIO(), io.StringIO()
            code = tr.main(args, io.StringIO(json.dumps(value)), out, err)
            return code, out.getvalue(), err.getvalue()
        with patch.object(tr, "_dns_tcp", side_effect=fake_wire) as dns, patch.object(tr, "_doh", side_effect=lambda r, _: fake_wire(r)) as doh, patch.object(tr, "_https", return_value={"tls_verified": True, "status": 401}) as https:
            self.assertEqual(invoke([])[0], 1)
            dns.assert_not_called()
            code, out, err = invoke(["--confirm-authorized"])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertNotIn(NAME, out)
            self.assertNotIn("192.0.2.", out)
            self.assertEqual(json.loads(out)["https"], "authentication-or-policy-response")
            self.assertEqual(dns.call_count, 2)
            self.assertEqual(doh.call_count, 2)
            self.assertEqual(doh.call_args.args[1], "192.0.2.54")
            self.assertEqual(https.call_args.args[1], "192.0.2.55")
            self.assertEqual(invoke(["--confirm-authorized"], {**config, "https_address": None})[0], 0)
        for value in ({}, {**config, "approved_hosts": []}, {**config, "resolvers": []},
                      {**config, "resolvers": [{}]}, {**config, "approved_hosts": "x"},
                      {**config, "resolvers": [{**config["resolvers"][0], "address": "192.0.2.1"}]},
                      {**config, "https_address": "hostname.test"}):
            self.assertEqual(invoke(["--confirm-authorized"], value)[0], 1)
        with patch.object(tr, "_CONFIG_MAX", 1):
            self.assertEqual(invoke(["--confirm-authorized"])[0], 1)
