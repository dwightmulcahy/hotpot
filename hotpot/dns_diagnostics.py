"""Bounded, explicitly scoped DNS/HTTPS diagnostic model.

Network transports are injected by local operator tooling; no sockets are opened here.
"""
from dataclasses import dataclass
import ipaddress
from itertools import islice
import re
import secrets
import struct
from urllib.parse import urlsplit

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TYPES = {"A": 1, "AAAA": 28}
_MAX_WIRE = 65535
_MAX_RESOLVERS = 4


@dataclass(frozen=True)
class Resolver:
    name: str
    transport: str
    endpoint: str
    role: str = "local"


@dataclass(frozen=True)
class DNSQuery:
    hostname: str
    kind: str
    resolver: Resolver
    wire: bytes
    timeout_seconds: int = 5
    max_response_bytes: int = _MAX_WIRE


@dataclass(frozen=True)
class HTTPSProbe:
    hostname: str
    method: str = "HEAD"
    path: str = "/"
    port: int = 443
    timeout_seconds: int = 5
    verify_tls: bool = True
    follow_redirects: bool = False


def hostname(value):
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError("invalid authorized hostname")
    normalized = value.removesuffix(".").lower()
    labels = normalized.split(".")
    if len(normalized) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("invalid authorized hostname")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ValueError("literal target addresses are unsupported")


def _resolver(resolver):
    if not isinstance(resolver, Resolver) or not isinstance(resolver.name, str) or not _LABEL.fullmatch(resolver.name):
        raise ValueError("invalid resolver name")
    if (not isinstance(resolver.endpoint, str) or len(resolver.endpoint) > 512
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in resolver.endpoint)
            or resolver.role not in ("local", "external")):
        raise ValueError("invalid resolver role or endpoint")
    if resolver.transport == "dns":
        address = ipaddress.ip_address(resolver.endpoint)
        if address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None):
            raise ValueError("invalid explicit DNS resolver")
    elif resolver.transport == "doh":
        endpoint = urlsplit(resolver.endpoint)
        if (endpoint.scheme != "https" or endpoint.username is not None or endpoint.password is not None
                or endpoint.port not in (None, 443) or endpoint.path != "/dns-query"
                or endpoint.query or endpoint.fragment or hostname(endpoint.hostname) != endpoint.hostname):
            raise ValueError("DoH requires an explicit HTTPS /dns-query endpoint")
    else:
        raise ValueError("unsupported resolver transport")
    return resolver


def _wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


def build_query(name, kind, query_id):
    name = hostname(name)
    if kind not in _TYPES or type(query_id) is not int or not 0 <= query_id <= 65535:
        raise ValueError("invalid fixed DNS query type or ID")
    return (struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0)
            + _wire_name(name) + struct.pack("!HH", _TYPES[kind], 1))


def _read_name(wire, offset):
    parts, visited = [], set()
    end = None
    total = 0
    while True:
        if offset >= len(wire) or offset in visited or len(visited) >= 128:
            raise ValueError("invalid compressed DNS name")
        visited.add(offset)
        length = wire[offset]
        offset += 1
        if length & 0xC0 == 0xC0:
            if offset >= len(wire):
                raise ValueError("truncated DNS name pointer")
            pointer = ((length & 0x3F) << 8) | wire[offset]
            if pointer >= offset - 1:
                raise ValueError("forward DNS name pointer")
            end = offset + 1 if end is None else end
            offset = pointer
            continue
        if length & 0xC0 or offset + length > len(wire):
            raise ValueError("invalid DNS label")
        if not length:
            return ".".join(parts), offset if end is None else end
        label = wire[offset:offset + length].decode("ascii").lower()
        if not _LABEL.fullmatch(label):
            raise ValueError("invalid DNS hostname label")
        parts.append(label)
        total += length + 1
        if total > 254:
            raise ValueError("DNS name exceeds bound")
        offset += length


def _rr(wire, offset):
    owner, offset = _read_name(wire, offset)
    if offset + 10 > len(wire):
        raise ValueError("truncated DNS resource record")
    rtype, rclass, ttl, length = struct.unpack_from("!HHIH", wire, offset)
    start, end = offset + 10, offset + 10 + length
    if end > len(wire):
        raise ValueError("truncated DNS resource data")
    return (owner, rtype, rclass, ttl, start, end), end


def _negative_ttl(wire, authority, name):
    candidates = []
    for owner, rtype, rclass, ttl, start, end in authority:
        if rtype != 6 or rclass != 1 or (owner and name != owner and not name.endswith("." + owner)):
            continue
        _, cursor = _read_name(wire, start)
        _, cursor = _read_name(wire, cursor)
        if cursor + 20 != end:
            raise ValueError("invalid DNS SOA data")
        minimum = struct.unpack_from("!IIIII", wire, cursor)[4]
        candidates.append(min(ttl, minimum))
    return min(candidates) if candidates else None


def parse_response(wire, name, kind, query_id):
    """Classify one wire response; never infer cache state or route correctness."""
    if not isinstance(wire, bytes) or not 12 <= len(wire) <= _MAX_WIRE:
        raise ValueError("invalid bounded DNS response")
    identifier, flags, questions, answers, authorities, additional = struct.unpack_from("!6H", wire)
    if (identifier != query_id or not flags & 0x8000 or flags & 0x7800
            or flags & 0x0200 or questions != 1 or answers + authorities + additional > 256):
        raise ValueError("unmatched or unsupported DNS response")
    qname, cursor = _read_name(wire, 12)
    if cursor + 4 > len(wire) or qname != hostname(name) or struct.unpack_from("!HH", wire, cursor) != (_TYPES[kind], 1):
        raise ValueError("DNS question does not match authorized query")
    cursor += 4
    sections = []
    for count in (answers, authorities, additional):
        records = []
        for _ in range(count):
            record, cursor = _rr(wire, cursor)
            records.append(record)
        sections.append(records)
    if cursor != len(wire):
        raise ValueError("unexpected trailing DNS data")
    answer, authority, extra = sections
    if any(r[1] == 41 for r in extra):
        raise ValueError("unsupported extended DNS response")
    rcode = flags & 0x000F
    result = {"status": "dns-error", "addresses": [], "negative_ttl": None}
    if rcode == 2:
        result["status"] = "servfail"
        return result
    if rcode == 3:
        result["status"] = "nxdomain"
        result["negative_ttl"] = _negative_ttl(wire, authority, qname)
        return result
    if rcode != 0:
        return result
    current, seen = qname, set()
    while current not in seen:
        seen.add(current)
        values, aliases = [], set()
        for owner, rtype, rclass, _, start, end in answer:
            if owner != current or rclass != 1:
                continue
            if rtype == _TYPES[kind]:
                size = 4 if kind == "A" else 16
                if end - start != size:
                    raise ValueError("invalid DNS address length")
                values.append(str(ipaddress.ip_address(wire[start:end])))
            elif rtype == 5:
                target, after = _read_name(wire, start)
                if not target or after != end:
                    raise ValueError("invalid DNS CNAME data")
                aliases.add(target)
        if values and aliases or len(aliases) > 1:
            raise ValueError("conflicting DNS answer")
        if values:
            result.update(status="answer", addresses=sorted(set(values)))
            return result
        if not aliases:
            result["negative_ttl"] = _negative_ttl(wire, authority, current)
            result["status"] = "nodata" if result["negative_ttl"] is not None else "indeterminate"
            return result
        current = aliases.pop()
    raise ValueError("cyclic DNS alias")


def _query(run, name, kind, resolver):
    identifier = secrets.randbits(16)
    request = DNSQuery(name, kind, resolver, build_query(name, kind, identifier))
    try:
        response = run(request)
        return parse_response(response, name, kind, identifier)
    except TimeoutError:
        status = "timeout"
    except OSError:
        status = "transport-error"
    except (ValueError, KeyError):
        status = "invalid-response"
    return {"status": status, "addresses": [], "negative_ttl": None}


def _https(run, name):
    try:
        result = run(HTTPSProbe(name))
        if not isinstance(result, dict) or set(result) != {"tls_verified", "status"} or result["tls_verified"] is not True:
            return "tls-unverified"
        status = result["status"]
        if type(status) is not int or not 100 <= status <= 599:
            return "invalid-response"
        if status in (401, 403):
            return "authentication-or-policy-response"
        if 300 <= status < 400:
            return "redirect-not-followed"
        return "https-response"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "transport-or-tls-error"
    except ValueError:
        return "invalid-response"


def diagnose(name, approved_hosts, resolvers, run_dns, run_https=None):
    """Run at most eight fixed queries against explicitly configured resolvers.

    Transport callbacks must honor the request timeout and size bound, perform
    authenticated HTTPS for DoH, and never follow redirects or collect secrets.
    The approved host list is supplied by trusted local operator tooling.
    """
    name = hostname(name)
    approved = tuple(islice(approved_hosts, 65))
    if len(approved) > 64 or name not in {hostname(value) for value in approved}:
        raise ValueError("hostname not explicitly authorized")
    resolvers = tuple(_resolver(resolver) for resolver in islice(resolvers, _MAX_RESOLVERS + 1))
    if not 1 <= len(resolvers) <= _MAX_RESOLVERS or len({r.name for r in resolvers}) != len(resolvers):
        raise ValueError("one through four distinct resolvers required")
    results = {r.name: {kind: _query(run_dns, name, kind, r) for kind in _TYPES} for r in resolvers}
    divergence = []
    for kind in _TYPES:
        comparable = [(r, results[r.name][kind]) for r in resolvers
                      if results[r.name][kind]["status"] in ("answer", "nxdomain", "nodata")]
        for index, (first, a) in enumerate(comparable):
            for second, b in comparable[index + 1:]:
                if (a["status"], a["addresses"]) != (b["status"], b["addresses"]):
                    divergence.append({"type": kind, "resolvers": [first.name, second.name],
                                       "possible_split_dns": first.role != second.role})
    return {"hostname": name, "results": results, "divergence": divergence,
            "https": _https(run_https, name) if run_https is not None else "not-tested",
            "route_verified": False}
