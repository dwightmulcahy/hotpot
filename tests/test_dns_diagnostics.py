import ipaddress
import struct
import unittest

from hotpot.dns_diagnostics import (
    DNSQuery, HTTPSProbe, Resolver, build_query, diagnose, hostname, parse_response,
)
from hotpot import dns_diagnostics as dns

NAME = "service.example.test"
LOCAL = Resolver("local", "dns", "192.0.2.53")
DOH = Resolver("doh", "doh", "https://dns.example.test/dns-query", "external")


def wire_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def rr(kind, data, owner=b"\xc0\x0c", ttl=120, klass=1):
    return owner + struct.pack("!HHIH", kind, klass, ttl, len(data)) + data


def soa(owner="example.test"):
    return rr(6, wire_name("ns.example.test") + wire_name("hostmaster.example.test")
              + struct.pack("!IIIII", 1, 2, 3, 4, 30), wire_name(owner), 120)


def response(query, entries=(), authority=(), extra=(), rcode=0, flags=0x8180):
    ident = struct.unpack_from("!H", query)[0]
    return (struct.pack("!6H", ident, flags | rcode, 1, len(entries), len(authority), len(extra))
            + query[12:] + b"".join((*entries, *authority, *extra)))


class DNSTest(unittest.TestCase):
    def setUp(self):
        self.query = build_query(NAME, "A", 42)

    def parse(self, **kwargs):
        return parse_response(response(self.query, **kwargs), NAME, "A", 42)

    def test_answer_alias_negative(self):
        one = rr(1, ipaddress.ip_address("192.0.2.1").packed)
        self.assertEqual(self.parse(entries=(one, one))["addresses"], ["192.0.2.1"])
        alias = rr(5, wire_name("target.example.test"))
        target = rr(1, ipaddress.ip_address("192.0.2.2").packed, wire_name("target.example.test"))
        self.assertEqual(self.parse(entries=(alias, target))["addresses"], ["192.0.2.2"])
        self.assertEqual(self.parse(authority=(soa(),))["status"], "nodata")
        self.assertEqual(self.parse(rcode=3, authority=(soa(),))["negative_ttl"], 30)
        self.assertEqual(self.parse(rcode=3, authority=(soa("unrelated.test"),))["negative_ttl"], None)
        self.assertEqual(self.parse(rcode=2)["status"], "servfail")
        self.assertEqual(self.parse(rcode=5)["status"], "dns-error")
        self.assertEqual(self.parse()["status"], "indeterminate")
        six = build_query(NAME, "AAAA", 9)
        wire = response(six, (rr(28, ipaddress.ip_address("2001:db8::1").packed),))
        self.assertEqual(parse_response(wire, NAME, "AAAA", 9)["addresses"], ["2001:db8::1"])

    def test_scope_and_queries(self):
        self.assertEqual(hostname("Service.Example.Test."), NAME)
        for name in ("192.0.2.1", "x", "a..test", "a.test..", "a/b.test", "a" * 256, None):
            with self.assertRaises(ValueError):
                hostname(name)
        for kind, identifier in (("TXT", 1), ("A", True), ("A", -1)):
            with self.assertRaises(ValueError):
                build_query(NAME, kind, identifier)
        for resolver in (None, Resolver("bad!", "dns", "192.0.2.1"),
                         Resolver("local", "dns", None),
                         Resolver("local", "dns", "0.0.0.0"),
                         Resolver("local", "dns", "224.0.0.1"),
                         Resolver("local", "dns", "fe80::1%eth0"),
                         Resolver("local", "doh", "http://dns.example.test/dns-query"),
                         Resolver("local", "doh", "https://user@dns.example.test/dns-query"),
                         Resolver("local", "doh", "https://dns.example.test:8443/dns-query"),
                         Resolver("local", "doh", "https://dns.example.test/dns-query?secret=x"),
                         Resolver("local", "doh", "https://dns.example.test/dns-query\n"),
                         Resolver("local", "other", "192.0.2.1")):
            with self.assertRaises(ValueError):
                diagnose(NAME, [NAME], [resolver], lambda _: b"")
        for approved in ([], [NAME] * 65):
            with self.assertRaises(ValueError):
                diagnose(NAME, approved, [LOCAL], lambda _: self.fail("must not query"))
        for resolvers in ([], [LOCAL, LOCAL], [Resolver(str(i), "dns", "192.0.2.1") for i in range(5)]):
            with self.assertRaises(ValueError):
                diagnose(NAME, [NAME], resolvers, lambda _: self.fail("must not query"))

    def test_resolver_divergence_and_https(self):
        requests = []
        def run(request):
            self.assertIsInstance(request, DNSQuery)
            self.assertEqual(request.timeout_seconds, 5)
            self.assertEqual(request.max_response_bytes, 65535)
            self.assertEqual(request.hostname, NAME)
            requests.append(request)
            if request.resolver == DOH:
                return response(request.wire, rcode=3, authority=(soa(),))
            if request.kind == "AAAA":
                return response(request.wire, authority=(soa(),))
            return response(request.wire, entries=(rr(1, b"\xc0\x00\x02\x01"),))
        def https(probe):
            self.assertEqual(probe, HTTPSProbe(NAME))
            return {"tls_verified": True, "status": 401}
        result = diagnose(NAME, [NAME], [LOCAL, DOH], run, https)
        self.assertEqual(len(requests), 4)
        self.assertEqual(result["results"]["doh"]["A"]["negative_ttl"], 30)
        self.assertEqual(len(result["divergence"]), 2)
        self.assertTrue(result["divergence"][0]["possible_split_dns"])
        self.assertEqual(result["https"], "authentication-or-policy-response")
        self.assertFalse(result["route_verified"])
        same_role = Resolver("other", "doh", DOH.endpoint)
        result = diagnose(NAME, [NAME], [LOCAL, same_role],
                          lambda r: response(r.wire, rcode=3) if r.resolver == same_role else response(r.wire, authority=(soa(),)))
        self.assertFalse(result["divergence"][0]["possible_split_dns"])
        self.assertEqual(result["https"], "not-tested")

    def test_errors_and_https_status(self):
        def fail(exc):
            def run(_):
                raise exc
            return run
        for error, expected in ((TimeoutError(), "timeout"), (OSError(), "transport-error"),
                                (ValueError(), "invalid-response")):
            result = diagnose(NAME, [NAME], [LOCAL], fail(error))
            self.assertEqual(result["results"]["local"]["A"]["status"], expected)
        for raw, expected in (({"tls_verified": False, "status": 200}, "tls-unverified"),
                              ({"tls_verified": True, "status": False}, "invalid-response"),
                              ({"tls_verified": True, "status": 302}, "redirect-not-followed"),
                              ({"tls_verified": True, "status": 200}, "https-response"),
                              (None, "tls-unverified")):
            self.assertEqual(dns._https(lambda _: raw, NAME), expected)
        for error, expected in ((TimeoutError(), "timeout"), (OSError(), "transport-or-tls-error"),
                                (ValueError(), "invalid-response")):
            self.assertEqual(dns._https(fail(error), NAME), expected)

    def test_malformed_wire(self):
        good = response(self.query)
        bad = [
            b"", good + b"x", good[:13], good[:16] + b"\x00",
            response(self.query, flags=0x0100), response(self.query, flags=0x8380),
            response(self.query, entries=(rr(1, b"abc"),)),
            response(self.query, entries=(rr(5, b"\xc0\xff"),)),
            response(self.query, entries=(rr(5, b"\x00"),)),
            response(self.query, entries=(rr(5, wire_name(NAME)),)),
            response(self.query, entries=(rr(5, wire_name("a.test")), rr(5, wire_name("b.test")))),
            response(self.query, entries=(rr(1, b"1234"), rr(5, wire_name("a.test")))),
            response(self.query, authority=(rr(6, b"\x00\x00", wire_name("example.test")),)),
            response(self.query, extra=(rr(41, b""),)),
            response(self.query, entries=(b"\xc0",)),
            response(self.query, entries=(b"\xc0\x0c\x00",)),
            response(self.query, entries=(rr(1, b"1234")[:-1],)),
        ]
        for wire in bad:
            with self.subTest(wire=wire[:20]), self.assertRaises(ValueError):
                parse_response(wire, NAME, "A", 42)
        with self.assertRaises(ValueError):
            parse_response(good, NAME, "A", 43)
        with self.assertRaises(ValueError):
            parse_response(good, "other.example.test", "A", 42)
        for wire in (b"\x40", b"\x01!", b"\x3f" + b"a" * 2, b"\xc0", b"\xc0\x00"):
            with self.assertRaises(ValueError):
                dns._read_name(wire, 0)
        with self.assertRaises(ValueError):
            dns._read_name((b"\x3f" + b"a" * 63) * 5 + b"\0", 0)
