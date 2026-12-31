"""Read-only injected Cloudflare API adapter and private route/DNS proposals."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlencode, urlsplit

API = "https://api.cloudflare.com/client/v4"
LIMIT = 256 * 1024
PAGE_SIZE = 50
MAX_PAGES = 10
MAX_ROUTES = 256
HEX = re.compile(r"[0-9a-f]{32}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{16,256}")


class CloudflarePlanError(ValueError):
    """Fixed diagnostic; never exposes provider response bodies or tokens."""


def _id(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise CloudflarePlanError("invalid provider identity")
    return value


def _hostname(value):
    if (not isinstance(value, str) or len(value) > 253 or "." not in value
            or any(not LABEL.fullmatch(part) for part in value.split("."))):
        raise CloudflarePlanError("canonical ASCII hostname required")
    return value


def _origin(value):
    if not isinstance(value, str) or len(value) > 512 or any(c.isspace() for c in value):
        raise CloudflarePlanError("invalid explicit proxy origin")
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise CloudflarePlanError("invalid explicit proxy origin") from None
    if (parsed.scheme not in ("http", "https") or not host or not port
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path
            or "%" in value or value != f"{parsed.scheme}://{parsed.netloc}"):
        raise CloudflarePlanError("unsupported explicit proxy origin")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        if not LABEL.fullmatch(host) or not host[0].isalpha() or host == "localhost":
            raise CloudflarePlanError("origin must be a literal private IP or explicit service name") from None
    else:
        if (not addr.is_private or addr.is_unspecified or addr.is_multicast or addr.is_link_local
                or getattr(addr, "ipv4_mapped", None) is not None):
            raise CloudflarePlanError("origin must be a private scoped endpoint")
        if str(addr) != host:
            raise CloudflarePlanError("canonical explicit proxy origin required")
    canonical_host = f"[{host}]" if ":" in host else host
    if value != f"{parsed.scheme}://{canonical_host}:{port}":
        raise CloudflarePlanError("canonical explicit proxy origin required")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CloudflarePlanError("ambiguous provider response")
        result[key] = value
    return result


def _json(data):
    if not isinstance(data, bytes) or len(data) > LIMIT:
        raise CloudflarePlanError("provider response limit")
    try:
        value = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise CloudflarePlanError("invalid provider response") from None
    if not isinstance(value, dict) or value.get("success") is not True or "result" not in value or value.get("errors"):
        raise CloudflarePlanError("provider read unsuccessful")
    return value


class ReadClient:
    """Injected read-only transport, deliberately no default network executor.

    Transport method signature is (method, absolute_url, headers) -> bytes.
    Caller must supply an independently authorized TLS-only, no-redirect,
    time/byte-bounded adapter; tests use synthetic responses.
    """

    def __init__(self, read_token, transport):
        if not isinstance(read_token, str) or not TOKEN.fullmatch(read_token) or not callable(transport):
            raise CloudflarePlanError("explicit scoped read token and transport required")
        self._token = read_token
        self._transport = transport

    def _get(self, path, query=None):
        # All paths originate exclusively from these fixed methods and
        # validated opaque IDs, not user URLs. Never send a write method.
        if path != "/zones" and not re.fullmatch(r"/(?:accounts/[0-9a-f]{32}/cfd_tunnel(?:/[0-9a-f-]{36}/configurations)?|zones/[0-9a-f]{32}/dns_records)", path):
            raise CloudflarePlanError("unsupported provider read path")
        url = API + path
        if query:
            url += "?" + urlencode(query)
        try:
            data = self._transport("GET", url, {"Authorization": f"Bearer {self._token}",
                                                "Accept": "application/json"})
        except Exception:
            raise CloudflarePlanError("provider read unavailable") from None
        return _json(data)

    def _list(self, path, filters):
        records = []
        expected_pages = None
        for page in range(1, MAX_PAGES + 1):
            envelope = self._get(path, filters | {"page": page, "per_page": PAGE_SIZE})
            result, info = envelope["result"], envelope.get("result_info")
            if (not isinstance(result, list) or len(result) > PAGE_SIZE
                    or not isinstance(info, dict) or type(info.get("page")) is not int
                    or info["page"] != page or type(info.get("total_pages")) is not int
                    or not 0 <= info["total_pages"] <= MAX_PAGES):
                raise CloudflarePlanError("incomplete provider page evidence")
            pages = info["total_pages"]
            if pages == 0:
                if page == 1 and not result and info.get("total_count") == 0:
                    return []
                raise CloudflarePlanError("invalid empty page evidence")
            if expected_pages is not None and pages != expected_pages:
                raise CloudflarePlanError("provider inventory changed during read")
            expected_pages = pages
            if page < pages and len(result) != PAGE_SIZE:
                raise CloudflarePlanError("incomplete provider page")
            if "count" in info and (type(info["count"]) is not int or info["count"] != len(result)):
                raise CloudflarePlanError("provider count mismatch")
            records.extend(result)
            if page == pages:
                if "total_count" in info and (type(info["total_count"]) is not int or info["total_count"] != len(records)):
                    raise CloudflarePlanError("provider total count mismatch")
                return records
        raise CloudflarePlanError("provider inventory page limit")

    def zones(self, name):
        name = _hostname(name)
        rows = self._list("/zones", {"name": name})
        result = []
        for row in rows:
            if not isinstance(row, dict) or row.get("name") != name or not isinstance(row.get("account"), dict):
                raise CloudflarePlanError("ambiguous zone inventory")
            status = row.get("status")
            if status not in ("active", "pending", "initializing", "moved", "deleted", "deactivated"):
                raise CloudflarePlanError("unknown zone status")
            result.append({"id": _id(row.get("id"), HEX), "name": name,
                           "account_id": _id(row["account"].get("id"), HEX), "status": status})
        if len({row["id"] for row in result}) != len(result):
            raise CloudflarePlanError("duplicate zone identity")
        return result

    def tunnels(self, account_id):
        account = _id(account_id, HEX)
        rows = self._list(f"/accounts/{account}/cfd_tunnel", {"is_deleted": "false"})
        result = []
        for row in rows:
            if not isinstance(row, dict) or row.get("deleted_at"):
                raise CloudflarePlanError("ambiguous tunnel inventory")
            source, status = row.get("config_src"), row.get("status")
            if source not in ("cloudflare", "local") or status not in ("inactive", "degraded", "healthy", "down"):
                raise CloudflarePlanError("unknown tunnel metadata")
            result.append({"id": _id(row.get("id"), UUID), "config_src": source, "status": status})
        if len({row["id"] for row in result}) != len(result):
            raise CloudflarePlanError("duplicate tunnel identity")
        return result

    def ingress(self, account_id, tunnel_id):
        account, tunnel = _id(account_id, HEX), _id(tunnel_id, UUID)
        result = self._get(f"/accounts/{account}/cfd_tunnel/{tunnel}/configurations")["result"]
        if not isinstance(result, dict) or not isinstance(result.get("config"), dict):
            raise CloudflarePlanError("missing tunnel routing configuration")
        config = result["config"]
        rows = config.get("ingress")
        if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROUTES:
            raise CloudflarePlanError("missing or excessive ingress inventory")
        projected = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("service"), str):
                raise CloudflarePlanError("invalid ingress record")
            host = row.get("hostname")
            if host is not None:
                if not isinstance(host, str):
                    raise CloudflarePlanError("invalid ingress hostname")
                if host.startswith("*."):
                    _hostname(host[2:])
                else:
                    _hostname(host)
            path = row.get("path")
            if path is not None and not isinstance(path, str):
                raise CloudflarePlanError("invalid ingress path")
            service = row["service"]
            if service != "http_status:404":
                try:
                    service = _origin(service)
                except CloudflarePlanError:
                    service = None  # never retain credentials or arbitrary origin strings
            projected.append({"hostname": host, "path_specific": bool(path),
                              "service": service,
                              "custom_policy": bool(row.get("originRequest")) or
                                               bool(set(row) - {"hostname", "path", "service", "originRequest"})})
        # Global origin policy may contain sensitive or security-relevant
        # settings; don't retain values or propose changing them.
        return {"routes": projected, "custom_global_policy": bool(config.get("originRequest")) or
                                                               bool(set(config) - {"ingress", "originRequest"})}

    def dns(self, zone_id, hostname):
        zone, host = _id(zone_id, HEX), _hostname(hostname)
        rows = self._list(f"/zones/{zone}/dns_records", {"name.exact": host})
        result = []
        for row in rows:
            if not isinstance(row, dict) or row.get("name") != host or not isinstance(row.get("type"), str):
                raise CloudflarePlanError("ambiguous DNS inventory")
            kind = row["type"]
            cname = None
            if kind == "CNAME":
                try:
                    cname = _hostname(row.get("content"))
                except CloudflarePlanError:
                    pass
            # TXT/other content is intentionally never retained.
            result.append({"id": _id(row.get("id"), HEX), "type": kind if kind == "CNAME" else "other",
                           "cname": cname, "proxied": row.get("proxied") is True})
        if len({row["id"] for row in result}) != len(result):
            raise CloudflarePlanError("duplicate DNS record identity")
        return result


FIELDS = {"public_ingress", "authorization_ref", "account_id", "zone_name", "zone_id",
          "tunnel_id", "hostname", "trusted_proxy_origin", "backend_origin",
          "origin_snapshot", "origin_scope"}


@dataclass(frozen=True)
class RouteProposal:
    status: str
    route_action: str
    dns_action: str
    projection_digest: str
    tunnel_status: str
    # Private review target, deliberately omitted from repr/summary.
    target: dict = field(repr=False)

    @property
    def redacted_summary(self):
        return {"schema": 1, "status": self.status, "route_action": self.route_action,
                "dns_action": self.dns_action, "write_authorized": False,
                "projection_digest": self.projection_digest, "tunnel_status": self.tunnel_status}


def _spec(value):
    if not isinstance(value, dict) or set(value) != FIELDS or value["public_ingress"] != "approved-planning":
        raise CloudflarePlanError("explicit scoped public planning decision required")
    spec = deepcopy(value)
    _id(spec["authorization_ref"], ID)
    _id(spec["account_id"], HEX)
    _id(spec["zone_id"], HEX)
    _id(spec["tunnel_id"], UUID)
    host, zone = _hostname(spec["hostname"]), _hostname(spec["zone_name"])
    if not host.endswith("." + zone):
        raise CloudflarePlanError("explicit subdomain within selected zone required")
    if (spec["origin_scope"] != "separate-trusted-proxy" or
            not isinstance(spec["origin_snapshot"], str) or not re.fullmatch(r"[0-9a-f]{64}", spec["origin_snapshot"])):
        raise CloudflarePlanError("separately reviewed trusted ingress evidence required")
    trusted = urlsplit(_origin(spec["trusted_proxy_origin"]))
    backend = urlsplit(_origin(spec["backend_origin"]))
    if (trusted.hostname, trusted.port) == (backend.hostname, backend.port):
        raise CloudflarePlanError("trusted ingress must differ from direct backend")
    return spec


def plan_route(client, specification):
    spec = _spec(specification)
    if not isinstance(client, ReadClient):
        raise CloudflarePlanError("explicit projected read client required")
    zones = client.zones(spec["zone_name"])
    tunnels = client.tunnels(spec["account_id"])
    zone = [row for row in zones if row["id"] == spec["zone_id"] and
            row["account_id"] == spec["account_id"] and row["status"] == "active"]
    tunnel = [row for row in tunnels if row["id"] == spec["tunnel_id"] and row["config_src"] == "cloudflare"]
    if len(zone) != 1 or len(tunnel) != 1:
        raise CloudflarePlanError("selected active zone or remotely managed tunnel unverified")
    ingress = client.ingress(spec["account_id"], spec["tunnel_id"])
    dns = client.dns(spec["zone_id"], spec["hostname"])
    routes = ingress["routes"]
    last = routes[-1]
    route_action = "conflict"
    target = spec["hostname"]
    if (not ingress["custom_global_policy"] and last["hostname"] is None and
            not last["path_specific"] and not last["custom_policy"] and last["service"] == "http_status:404"):
        matched = []
        shadow = False
        for index, item in enumerate(routes[:-1]):
            host = item["hostname"]
            if host is None or (host.startswith("*.") and target.endswith(host[1:])):
                shadow = True
            elif host == target:
                matched.append((index, item))
        if not shadow and not matched:
            route_action = "propose-insert-before-catchall"
        elif not shadow and len(matched) == 1:
            _, item = matched[0]
            if not item["path_specific"] and not item["custom_policy"] and item["service"] not in (None, "http_status:404"):
                route_action = ("retain" if item["service"] == spec["trusted_proxy_origin"] else
                                "propose-origin-change")
    expected = f"{spec['tunnel_id']}.cfargotunnel.com"
    if not dns:
        dns_action = "propose-create-proxied-cname"
    elif len(dns) == 1 and dns[0]["type"] == "CNAME" and dns[0]["cname"] == expected and dns[0]["proxied"]:
        dns_action = "retain"
    else:
        dns_action = "conflict"
    status = ("needs-operator-review" if "conflict" in (route_action, dns_action) else
              "no-change" if route_action == dns_action == "retain" else "proposal-only")
    evidence = {"zone": zone[0], "tunnel": tunnel[0], "ingress": ingress, "dns": dns,
                "target": spec}
    digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return RouteProposal(status, route_action, dns_action, digest, tunnel[0]["status"], spec)
