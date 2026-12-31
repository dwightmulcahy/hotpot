"""Review named deployment profiles against registry and offline topology intent."""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys

from hotpot.network_allocation import plan_static_address
from hotpot_common.app_registry import parse_app_registry
from scripts.audit_backend_exposure import FIELDS, _bool, _identifier, _listener, _normalize, _object, _unsafe, _unique

LIMIT = 256 * 1024
ARCHITECTURES = {"qnap-host", "standard-compose"}
INGRESS = {"lan-only", "tunnel-only", "mixed-ingress"}
ALLOCATION_KEYS = {
    "driver", "ipv6_enabled", "subnets", "gateway", "dynamic_pool", "assignments",
    "other_networks", "reserved_addresses", "target", "new_target", "preferred",
}


def _items(value):
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("invalid bounded list")
    return value


def _set(value, normalize):
    items = [normalize(item) for item in _items(value)]
    if len(items) != len(set(items)):
        raise ValueError("duplicate evidence")
    return set(items)


def _frontends(value):
    result, core_modes = {}, {}
    for record in _items(value):
        _object(record, {"listener", "core", "mode", "trusted_cidrs"})
        endpoint = _listener(record["listener"])
        core = _identifier(record["core"])
        mode = record["mode"]
        if mode not in ("direct", "cloudflare") or endpoint in result:
            raise ValueError("invalid frontend")
        if core in core_modes and core_modes[core] != mode:
            raise ValueError("shared direct and trusted frontend")
        core_modes[core] = mode
        trusted = _normalize("trusted_proxy_cidrs", record["trusted_cidrs"])
        result[endpoint] = (core, mode, trusted)
    return result


def _worker_facts(value):
    result = {}
    for worker in _items(value):
        _object(worker, {"service", "networks"})
        service = _identifier(worker["service"])
        if service in result:
            raise ValueError("duplicate worker")
        result[service] = _set(worker["networks"], _identifier)
    return result


def _trusted_exact(cidr, listener):
    network = ipaddress.ip_network(cidr)
    address = ipaddress.ip_address(listener.address)
    if listener.scope == "private-network":
        return str(network) == listener.trusted_peer
    # Host-local ingress has a different trust boundary from private relay.
    return (address == ipaddress.ip_address("127.0.0.1" if address.version == 4 else "::1")
            and network.prefixlen == network.max_prefixlen and network.network_address == address)


def review(registry, document):
    """Return fixed review codes only; never claims runtime or parser acceptance."""
    required = {"schema", "app", "profile", "architecture", "ingress", "public_opt_in",
                "bookmarks", "policy", "frontends", "workers", "allocation"}
    _object(document, required | {"retire_lan_bookmarks", "public_scope"}, partial=True)
    if not required <= document.keys():
        raise ValueError("incomplete profile")
    if type(document["schema"]) is not int or document["schema"] != 1:
        raise ValueError("unsupported schema")
    ident = _identifier(document["app"])
    architecture, ingress, profile = document["architecture"], document["ingress"], document["profile"]
    if (architecture not in ARCHITECTURES or ingress not in INGRESS or
            profile not in (architecture, ingress)):
        raise ValueError("invalid named deployment profile")
    public = _bool(document["public_opt_in"])
    retire = _bool(document.get("retire_lan_bookmarks", False))
    public_scope = document.get("public_scope")
    if retire and ingress != "tunnel-only":
        raise ValueError("LAN retirement requires tunnel-only profile")
    if public_scope not in (None, "dedicated-application-reviewed") or (public_scope and not public):
        raise ValueError("invalid public scope")
    bookmarks = _set(document["bookmarks"], _listener)
    policy = {k: _normalize(k, v) for k, v in _object(document["policy"], FIELDS).items()}
    frontend = _frontends(document["frontends"])
    workers = _worker_facts(document["workers"])
    raw_allocation = document["allocation"]
    allocation = (None if raw_allocation is None else
                  plan_static_address(**_object(raw_allocation, ALLOCATION_KEYS)))
    app = registry.by_id().get(ident)
    findings = []
    draft_available = False
    if app is None or app.desired is None:
        findings.append("missing-versioned-deployment-intent")
    else:
        desired = app.desired
        lan = {(item.address, item.port) for item in desired.listeners if item.ingress == "lan"}
        trusted = {(item.address, item.port) for item in desired.listeners if item.ingress == "trusted-proxy"}
        has_lan, has_public = ingress != "tunnel-only", ingress != "lan-only"
        if bool(lan) != has_lan or bool(trusted) != has_public:
            findings.append("registry-listeners-do-not-match-profile")
        if public != has_public or bool(desired.tunnel_id) != has_public or bool(app.cloudflare) != has_public:
            findings.append("public-ingress-not-explicitly-authorized")
        if not bookmarks <= lan and not (retire and ingress == "tunnel-only"):
            findings.append("existing-lan-bookmark-not-preserved")
        if policy["proxy_listeners"] != lan | trusted or policy["backend_networks"] != {desired.network}:
            findings.append("policy-and-registry-topology-disagree")
        if any(_unsafe(key, value) for key, value in policy.items()):
            findings.append("unsafe-policy")
        routes = policy["ingress_routes"]
        if bool({route for route in routes if route[1] == "lan"}) != has_lan or (
                bool({route for route in routes if route[1] == "cloudflare"}) != has_public or
                any(kind not in ("lan", "cloudflare") for _, kind, _ in routes)):
            findings.append("unexpected-ingress-route")
        if set(frontend) != lan | trusted:
            findings.append("missing-or-extra-frontend")
        aggregate = set()
        registry_listeners = {(item.address, item.port): item for item in desired.listeners}
        cores = {(item.listener_address, item.listener_port): item for item in desired.ingress_cores}
        for endpoint, (core, mode, cidrs) in frontend.items():
            if endpoint in cores and core != cores[endpoint].instance_id:
                findings.append("frontend-identity-does-not-match-registry")
            aggregate.update(cidrs)
            if endpoint in lan and (mode != "direct" or cidrs):
                findings.append("direct-frontend-must-not-trust-forwarded-identity")
            if endpoint in trusted and (mode != "cloudflare" or len(cidrs) != 1 or
                                        not all(_trusted_exact(cidr, registry_listeners[endpoint]) for cidr in cidrs)):
                findings.append("trusted-frontend-needs-exact-local-peer")
        if aggregate != policy["trusted_proxy_cidrs"]:
            findings.append("frontend-trust-does-not-match-policy")
        if set(workers) != set(desired.workers) or any(desired.network not in nets for nets in workers.values()):
            findings.append("worker-network-intent-not-preserved")
        if allocation is None:
            if architecture == "qnap-host" or desired.backend_address is not None:
                findings.append("static-address-review-required")
        elif (allocation.target != desired.backend_service or allocation.static_address != desired.backend_address or
              not set(desired.workers) <= {owner for owner, _ in allocation.unchanged_assignments} or
              policy["ipv6_enabled"]):
            findings.append("allocation-does-not-match-reviewed-backend-or-workers")
        # #153 supports an explicit, standard bridge split draft only. Registry
        # agreement cannot prove effective parser or dedicated relay topology.
        if (has_public and architecture == "standard-compose" and cores and
                set(cores) == lan | trusted and
                all(core.network_mode == "bridge" for core in cores.values()) and
                all(registry_listeners[endpoint].scope == "private-network" for endpoint in trusted)
                and desired.public_only == (ingress == "tunnel-only")):
            draft_available = True
            if public_scope != "dedicated-application-reviewed":
                findings.append("dedicated-public-tunnel-review-required")
            if ingress == "tunnel-only" and not retire:
                findings.append("explicit-lan-retirement-required")
    unsupported = ((ingress != "lan-only" and not draft_available) or policy["ipv6_enabled"] or
                   any(ipaddress.ip_address(endpoint[0]).version != 4 for endpoint in frontend))
    return {"schema": 1, "app": ident, "profile": profile,
            "status": "needs-review" if findings else "unsupported-profile" if unsupported else
                      "draft-review-ready" if draft_available else "review-ready",
            "findings": sorted(set(findings)), "generator_verified": False,
            "public_generator_available": draft_available and not unsupported and not findings,
            "automatic_apply": False, "protection": "unverified"}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("input limit")
        payload = _object(json.loads(raw, object_pairs_hook=_unique), {"registry", "profile"})
        report = review(parse_app_registry(payload["registry"]), payload["profile"])
    except (ValueError, TypeError, RuntimeError, AttributeError, OverflowError, RecursionError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(report["status"] not in ("review-ready", "draft-review-ready"))


if __name__ == "__main__":
    sys.exit(main())
