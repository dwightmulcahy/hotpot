"""Offline audit of one sanitized application topology; never queries the host."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys

LIMIT = 128 * 1024
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
FIELDS = {
    "backend_published", "backend_host_network", "proxy_listeners", "backend_networks",
    "ipv6_enabled", "ingress_routes", "trusted_proxy_cidrs", "firewall_order",
    "credential_refs",
}
LIST_FIELDS = {
    "proxy_listeners", "backend_networks", "ingress_routes", "trusted_proxy_cidrs",
    "credential_refs",
}
CHECKS = {
    "backend_published": "backend-port-published",
    "backend_host_network": "backend-host-network",
    "proxy_listeners": "listener-policy-mismatch",
    "backend_networks": "backend-network-mismatch",
    "ipv6_enabled": "ipv6-policy-mismatch",
    "ingress_routes": "ingress-route-mismatch",
    "trusted_proxy_cidrs": "trusted-proxy-mismatch",
    "firewall_order": "firewall-order-unverified-or-unsafe",
    "credential_refs": "credential-scope-mismatch",
}
PROBES = {"backend_healthy", "proxy_healthy", "backend_ipv4_denied", "backend_ipv6_denied", "lan_proxy_reachable",
          "public_proxy_reachable", "worker_connectivity"}


def _bool(value):
    if type(value) is not bool:
        raise ValueError("invalid boolean")
    return value


def _object(value, fields, *, partial=False):
    if not isinstance(value, dict) or set(value) - fields or (not partial and set(value) != fields):
        raise ValueError("invalid object fields")
    return value


def _identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


def _listener(value):
    _object(value, {"address", "port"})
    if type(value["port"]) is not int or not 1 <= value["port"] <= 65535:
        raise ValueError("invalid port")
    if not isinstance(value["address"], str) or "%" in value["address"]:
        raise ValueError("invalid address")
    return (str(ipaddress.ip_address(value["address"])), value["port"])


def _route(value):
    _object(value, {"id", "kind", "destination"})
    if value["kind"] not in ("cloudflare", "reverse-proxy", "lan", "other"):
        raise ValueError("invalid ingress kind")
    if value["destination"] not in ("hotpot", "backend", "unknown"):
        raise ValueError("invalid ingress destination")
    return (_identifier(value["id"]), value["kind"], value["destination"])


def _credential(value):
    _object(value, {"id", "scope"})
    if value["scope"] not in ("collector", "policy", "shared", "admin", "unknown"):
        raise ValueError("invalid credential scope")
    return (_identifier(value["id"]), value["scope"])


def _cidr(value):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        raise ValueError("invalid CIDR")
    return str(ipaddress.ip_network(value, strict=True))


NORMALIZE = {"proxy_listeners": _listener, "backend_networks": _identifier,
             "ingress_routes": _route, "trusted_proxy_cidrs": _cidr,
             "credential_refs": _credential}


def _normalize(key, value):
    if key not in LIST_FIELDS:
        return _bool(value)
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("invalid list")
    entries = [NORMALIZE[key](v) for v in value]
    if len(set(entries)) != len(entries):
        raise ValueError("duplicate list entry")
    return set(entries)


def _unsafe(key, value):
    if key in ("backend_published", "backend_host_network"):
        return value
    if key == "firewall_order":
        return not value
    if key == "ingress_routes":
        return (any(destination != "hotpot" for _, _, destination in value)
                or len({ident for ident, _, _ in value}) != len(value))
    if key == "credential_refs":
        return (any(scope not in ("collector", "policy") for _, scope in value)
                or len({ident for ident, _ in value}) != len(value)
                or {scope for _, scope in value} != {"collector", "policy"})
    if key == "trusted_proxy_cidrs":
        networks = [ipaddress.ip_network(cidr) for cidr in value]
        return any(network.prefixlen == 0
                   for version in (4, 6)
                   for network in ipaddress.collapse_addresses(n for n in networks if n.version == version))
    return False


def audit(manifest):
    """Evaluate declared policy, inspected facts, and operator-supplied probe receipts."""
    _object(manifest, {"schema", "snapshot", "intended", "observed", "probes", "required_probes"})
    if type(manifest["schema"]) is not int or manifest["schema"] != 1:
        raise ValueError("unsupported schema")
    snapshot = _identifier(manifest["snapshot"])
    intended = _object(manifest["intended"], FIELDS)
    observed = _object(manifest["observed"], FIELDS, partial=True)
    required = manifest["required_probes"]
    if not isinstance(required, list) or any(not isinstance(v, str) or v not in PROBES for v in required):
        raise ValueError("invalid required probes")
    required_set = set(required)
    if len(required_set) != len(required) or not {"backend_healthy", "proxy_healthy", "backend_ipv4_denied", "backend_ipv6_denied"} <= required_set:
        raise ValueError("missing or duplicate required probes")
    routes = _normalize("ingress_routes", intended["ingress_routes"])
    if any(kind == "lan" for _, kind, _ in routes) and "lan_proxy_reachable" not in required_set:
        raise ValueError("missing LAN probe")
    if any(kind != "lan" for _, kind, _ in routes) and "public_proxy_reachable" not in required_set:
        raise ValueError("missing external probe")
    receipts = _object(manifest["probes"], PROBES, partial=True)
    findings = {}
    for key in sorted(FIELDS):
        policy = _normalize(key, intended[key])
        facts = _normalize(key, observed[key]) if key in observed else None
        if _unsafe(key, policy) or (facts is not None and (_unsafe(key, facts) or facts != policy)):
            status = "failed"
        elif facts is None:
            status = "intended"
        else:
            status = "inspected"
        findings[CHECKS[key]] = status
    for key, receipt in receipts.items():
        _object(receipt, {"snapshot", "passed"})
        _identifier(receipt["snapshot"])
        _bool(receipt["passed"])
    for key in sorted(required_set | receipts.keys()):
        receipt = receipts.get(key)
        if receipt is None or receipt["snapshot"] != snapshot:
            status = "unverified"
        else:
            status = "verified" if receipt["passed"] else "failed"
        findings[key] = status
    states = set(findings.values())
    if "failed" in states:
        overall = "failed"
    elif states <= {"inspected", "verified"}:
        overall = "verified"
    elif states <= {"intended", "unverified"}:
        overall = "intended"
    else:
        overall = "unverified"
    return {"schema": 1, "status": overall, "evidence_source": "operator-supplied", "checks": findings}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        report = audit(json.loads(data, object_pairs_hook=_unique))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
