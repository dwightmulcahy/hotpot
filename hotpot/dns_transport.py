"""Operator-scoped numeric-address DNS/DoH and HTTPS transport adapters."""
import argparse
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlsplit

from hotpot.dns_diagnostics import DNSQuery, HTTPSProbe, Resolver, diagnose, hostname

_HEADER_MAX = 8192
_CONFIG_MAX = 65536
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [ -~]*)?")
_FIELD = re.compile(rb"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
_HEX = re.compile(rb"[0-9A-Fa-f]{1,8}")


def _numeric(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("explicit numeric IP required")
    address = ipaddress.ip_address(value)
    if (address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None)
            or getattr(address, "ipv4_mapped", None)):
        raise ValueError("unsupported explicit IP")
    return address


def _remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("diagnostic deadline exceeded")
    return value


def _connect(address, port, deadline):
    address = _numeric(address)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(_remaining(deadline))
        endpoint = (str(address), port) if address.version == 4 else (str(address), port, 0, 0)
        sock.connect(endpoint)
        return sock
    except BaseException:
        sock.close()
        raise


def _send(sock, data, deadline):
    sock.settimeout(_remaining(deadline))
    sock.sendall(data)


class _Reader:
    def __init__(self, sock, deadline):
        self.sock, self.deadline = sock, deadline
        self.pending = bytearray()

    def receive(self, count):
        self.sock.settimeout(_remaining(self.deadline))
        return self.sock.recv(count)

    def exact(self, count):
        while len(self.pending) < count:
            chunk = self.receive(min(65536, count - len(self.pending)))
            if not chunk:
                raise ValueError("truncated diagnostic response")
            self.pending.extend(chunk)
        data = bytes(self.pending[:count])
        del self.pending[:count]
        return data

    def until(self, end, limit):
        while True:
            index = self.pending.find(end)
            if index >= 0:
                size = index + len(end)
                if size > limit:
                    raise ValueError("diagnostic delimiter exceeds bound")
                return self.exact(size)
            if len(self.pending) >= limit:
                raise ValueError("diagnostic framing exceeds bound")
            chunk = self.receive(min(4096, limit - len(self.pending)))
            if not chunk:
                raise ValueError("truncated diagnostic framing")
            self.pending.extend(chunk)

    def to_eof(self, limit):
        data = bytearray(self.pending)
        self.pending.clear()
        while len(data) <= limit:
            chunk = self.receive(min(4096, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
        raise ValueError("diagnostic body exceeds bound")


def _dns_tcp(request):
    if len(request.wire) > 512 or request.max_response_bytes > 65535:
        raise ValueError("unsupported fixed DNS query size")
    deadline = time.monotonic() + request.timeout_seconds
    with _connect(request.resolver.endpoint, 53, deadline) as sock:
        _send(sock, struct.pack("!H", len(request.wire)) + request.wire, deadline)
        reader = _Reader(sock, deadline)
        length = struct.unpack("!H", reader.exact(2))[0]
        if not 12 <= length <= request.max_response_bytes:
            raise ValueError("DNS TCP response exceeds bound")
        return reader.exact(length)


def _tls(address, name, deadline):
    # No environment proxy, system hostname resolution, redirects or insecure TLS.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    raw = _connect(address, 443, deadline)
    try:
        wrapped = context.wrap_socket(raw, server_hostname=hostname(name), do_handshake_on_connect=False)
    except BaseException:
        raw.close()
        raise
    try:
        wrapped.settimeout(_remaining(deadline))
        wrapped.do_handshake()
        return wrapped
    except BaseException:
        wrapped.close()
        raise


def _headers(reader):
    raw = reader.until(b"\r\n\r\n", _HEADER_MAX)
    first, *lines = raw[:-4].split(b"\r\n")
    match = _STATUS.fullmatch(first)
    if not match or int(match[1]) < 200:
        raise ValueError("unsupported HTTP status line")
    headers = {}
    for line in lines:
        key, sep, value = line.partition(b":")
        if not sep or not _FIELD.fullmatch(key) or any(byte < 32 and byte != 9 or byte > 126 for byte in value):
            raise ValueError("invalid HTTP header")
        name = key.lower()
        if name in (b"content-length", b"transfer-encoding", b"content-type", b"content-encoding"):
            if name in headers:
                raise ValueError("duplicate HTTP framing header")
            headers[name] = value.strip()
    return int(match[1]), headers


def _body(reader, headers, limit):
    encoding = headers.get(b"content-encoding", b"identity").lower()
    if encoding != b"identity":
        raise ValueError("unsupported compressed HTTP response")
    transfer = headers.get(b"transfer-encoding")
    length = headers.get(b"content-length")
    if transfer is not None:
        if transfer.lower() != b"chunked" or length is not None:
            raise ValueError("unsupported HTTP body framing")
        data = bytearray()
        for _ in range(1024):
            size = reader.until(b"\r\n", 18)[:-2]
            if not _HEX.fullmatch(size):
                raise ValueError("unsupported HTTP chunk size")
            count = int(size, 16)
            if count == 0:
                if reader.exact(2) != b"\r\n":
                    raise ValueError("unsupported HTTP trailers")
                return bytes(data)
            if len(data) + count > limit:
                raise ValueError("HTTP body exceeds bound")
            data.extend(reader.exact(count))
            if reader.exact(2) != b"\r\n":
                raise ValueError("malformed HTTP chunk")
        raise ValueError("too many HTTP chunks")
    if length is not None:
        if not length.isdigit() or len(length) > 8 or int(length) > limit:
            raise ValueError("HTTP body exceeds bound")
        return reader.exact(int(length))
    return reader.to_eof(limit)


def _doh(request, explicit_address):
    endpoint = urlsplit(request.resolver.endpoint)
    name = hostname(endpoint.hostname)
    if (endpoint.scheme != "https" or endpoint.path != "/dns-query" or endpoint.port not in (None, 443)
            or endpoint.username is not None or endpoint.password is not None or endpoint.query or endpoint.fragment
            or len(request.wire) > 512 or request.max_response_bytes > 65535):
        raise ValueError("unsupported fixed DoH request")
    deadline = time.monotonic() + request.timeout_seconds
    with _tls(explicit_address, name, deadline) as sock:
        headers = (f"POST /dns-query HTTP/1.1\r\nHost: {name}\r\n"
                   "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                   f"Content-Length: {len(request.wire)}\r\nConnection: close\r\n\r\n")
        _send(sock, headers.encode("ascii") + request.wire, deadline)
        reader = _Reader(sock, deadline)
        status, response_headers = _headers(reader)
        if status != 200 or response_headers.get(b"content-type", b"").split(b";")[0].strip().lower() != b"application/dns-message":
            raise ValueError("DoH HTTPS response rejected")
        return _body(reader, response_headers, request.max_response_bytes)


def _https(probe, explicit_address):
    name = hostname(probe.hostname)
    if (probe.method, probe.path, probe.port, probe.verify_tls, probe.follow_redirects) != (
        "HEAD", "/", 443, True, False
    ):
        raise ValueError("unsupported fixed HTTPS probe")
    deadline = time.monotonic() + probe.timeout_seconds
    with _tls(explicit_address, name, deadline) as sock:
        request = f"HEAD / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"
        _send(sock, request.encode("ascii"), deadline)
        status, _ = _headers(_Reader(sock, deadline))
        return {"tls_verified": True, "status": status}


def run_config(config):
    """Run one independently approved, explicitly numeric local operator configuration."""
    if not isinstance(config, dict) or set(config) != {"hostname", "approved_hosts", "resolvers", "https_address"}:
        raise ValueError("invalid diagnostic config")
    if not isinstance(config["approved_hosts"], list) or not isinstance(config["resolvers"], list):
        raise ValueError("invalid diagnostic scope")
    if not 1 <= len(config["resolvers"]) <= 4:
        raise ValueError("one through four resolvers required")
    doh_addresses, resolvers = {}, []
    for entry in config["resolvers"]:
        if not isinstance(entry, dict) or set(entry) != {"name", "transport", "endpoint", "role", "address"}:
            raise ValueError("invalid resolver config")
        if entry["transport"] == "doh":
            doh_addresses[entry["name"]] = str(_numeric(entry["address"]))
        elif entry["address"] is not None:
            raise ValueError("ordinary DNS endpoint is already numeric")
        else:
            _numeric(entry["endpoint"])
        resolvers.append(Resolver(**{key: entry[key] for key in ("name", "transport", "endpoint", "role")}))
    https_address = config["https_address"]
    if https_address is not None:
        https_address = str(_numeric(https_address))

    def query(request):
        if not isinstance(request, DNSQuery):
            raise ValueError("invalid diagnostic request")
        if request.resolver.transport == "dns":
            return _dns_tcp(request)
        return _doh(request, doh_addresses[request.resolver.name])

    def probe(request):
        if not isinstance(request, HTTPSProbe):
            raise ValueError("invalid HTTPS request")
        return _https(request, https_address)

    result = diagnose(config["hostname"], config["approved_hosts"], resolvers, query,
                      probe if https_address is not None else None)
    # No raw DNS address, hostname, resolver endpoint, HTTP header or credential
    # appears in the default CLI result.
    return {"results": {
        name: {kind: {"status": value["status"], "address_count": len(value["addresses"]),
                      "negative_ttl": value["negative_ttl"]} for kind, value in records.items()}
        for name, records in result["results"].items()
    }, "divergence": result["divergence"], "https": result["https"], "route_verified": False}


def main(argv=None, stdin=None, stdout=None, stderr=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="confirm target and resolver endpoints are explicitly authorized")
    args = parser.parse_args(argv)
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        if not args.confirm_authorized:
            raise ValueError("explicit operator confirmation required")
        raw = stdin.read(_CONFIG_MAX + 1)
        if len(raw) > _CONFIG_MAX:
            raise ValueError("diagnostic input exceeds bound")
        result = run_config(json.loads(raw))
    except (ValueError, TypeError, OSError, KeyError):
        print("Diagnostic refused; verify approved target and resolver scope.", file=stderr)
        return 1
    print(json.dumps(result, sort_keys=True), file=stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
