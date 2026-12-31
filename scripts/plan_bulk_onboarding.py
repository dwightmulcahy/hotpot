"""Offline bulk onboarding review and resume planning. Never deploys anything."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys

from scripts.audit_backend_exposure import _identifier, _object, _unique

LIMIT = 256 * 1024
MAX_APPS = 128
MAX_FACTS = 256


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _hex(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("invalid digest")
    return value


def _items(value, maximum=MAX_FACTS):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("invalid bounded list")
    return value


def _address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid address")
    address = ipaddress.ip_address(value)
    if address.is_unspecified or address.is_multicast or address.is_link_local or getattr(address, "ipv4_mapped", None):
        raise ValueError("unsupported binding address")
    return address


def _port(value):
    _object(value, {"address", "port"})
    address = _address(value["address"])
    port = value["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid port")
    return (str(address), port)


def _allocation(value):
    _object(value, {"network", "subnet", "address"})
    network = _identifier(value["network"])
    if not isinstance(value["subnet"], str) or "/" not in value["subnet"] or "%" in value["subnet"]:
        raise ValueError("invalid subnet")
    subnet = ipaddress.ip_network(value["subnet"], strict=True)
    address = _address(value["address"])
    if subnet.prefixlen == 0 or address.is_loopback or address not in subnet or address == subnet.network_address or address == subnet.broadcast_address:
        raise ValueError("invalid static allocation")
    return network, str(subnet), str(address)


def _order(apps):
    pending, order = set(apps), []
    while pending:
        ready = sorted(app for app in pending if set(apps[app]["dependencies"]) <= set(order))
        if not ready:
            raise ValueError("dependency cycle")
        order.extend(ready)
        pending.difference_update(ready)
    return order


def review(document):
    """Canonicalize an explicit proposed plan, reject ambiguous allocations."""
    _object(document, {"schema", "applications"})
    if type(document["schema"]) is not int or document["schema"] != 1:
        raise ValueError("unsupported schema")
    apps, ports, networks, addresses = {}, set(), {}, set()
    for record in _items(document["applications"], MAX_APPS):
        _object(record, {"id", "dependencies", "plan_digest", "listeners", "allocations"})
        app = _identifier(record["id"])
        if app in apps:
            raise ValueError("duplicate app")
        deps = [_identifier(dep) for dep in _items(record["dependencies"], MAX_APPS)]
        if app in deps or len(deps) != len(set(deps)):
            raise ValueError("invalid dependencies")
        listeners = sorted(_port(item) for item in _items(record["listeners"]))
        allocations = sorted(_allocation(item) for item in _items(record["allocations"]))
        if len(ports) + len(listeners) > MAX_FACTS or len(addresses) + len(allocations) > MAX_FACTS:
            raise ValueError("total allocation limit")
        for port in listeners:
            if port in ports:
                raise ValueError("listener collision")
            ports.add(port)
        for name, cidr, address in allocations:
            subnet = ipaddress.ip_network(cidr)
            if name in networks and networks[name] != subnet:
                raise ValueError("ambiguous named network")
            if any(name != other and subnet.overlaps(existing) for other, existing in networks.items()):
                raise ValueError("network overlap")
            networks[name] = subnet
            # A concrete backend address must not be assigned twice, even on separate bridges.
            if address in addresses:
                raise ValueError("static address collision")
            addresses.add(address)
        apps[app] = {"dependencies": sorted(deps), "plan_digest": _hex(record["plan_digest"]),
                     "listeners": listeners, "allocations": allocations}
    if not apps or any(set(record["dependencies"]) - apps.keys() for record in apps.values()):
        raise ValueError("missing app or dependency")
    order = _order(apps)
    digest = _digest({"schema": 1, "applications": apps})
    return {"schema": 1, "plan_digest": digest, "order": order, "applications": {
        app: {"dependencies": apps[app]["dependencies"],
              "approval_digest": _digest([digest, app, apps[app]["plan_digest"]])}
        for app in order}, "automatic_apply": False}


def resume(document, approvals, checkpoint, retry):
    """Review only; checkpoint outcomes are supplied by the operator, not authenticated."""
    plan = review(document)
    apps = plan["applications"]
    _object(approvals, set(apps), partial=True)
    for app, approval in approvals.items():
        if _hex(approval) != apps[app]["approval_digest"]:
            raise ValueError("approval mismatch")
    _object(checkpoint, {"plan_digest", "results"})
    if _hex(checkpoint["plan_digest"]) != plan["plan_digest"]:
        raise ValueError("stale checkpoint")
    outcomes = _object(checkpoint["results"], set(apps), partial=True)
    for app, receipt in outcomes.items():
        _object(receipt, {"approval_digest", "status"})
        if _hex(receipt["approval_digest"]) != apps[app]["approval_digest"]:
            raise ValueError("checkpoint approval mismatch")
        if receipt["status"] not in ("succeeded", "failed"):
            raise ValueError("invalid checkpoint status")
    succeeded = {app for app, receipt in outcomes.items() if receipt["status"] == "succeeded"}
    for app in outcomes:
        if not set(apps[app]["dependencies"]) <= succeeded:
            raise ValueError("checkpoint dependency not completed")
    retry_requested = [_identifier(app) for app in _items(retry, MAX_APPS)]
    if len(set(retry_requested)) != len(retry_requested) or any(
            app not in outcomes or outcomes[app]["status"] != "failed" or app not in approvals
            for app in retry_requested):
        raise ValueError("retry needs a fresh explicit approval of the failed app")
    statuses = []
    for app in plan["order"]:
        if app in succeeded:
            state = "completed"
        elif not set(apps[app]["dependencies"]) <= succeeded:
            state = "blocked-dependency"
        elif app in outcomes and app not in retry_requested:
            state = "failed-needs-review"
        elif app not in approvals:
            state = "needs-approval"
        else:
            state = "ready-for-operator"
        statuses.append({"id": app, "status": state})
    return {"schema": 1, "plan_digest": plan["plan_digest"], "applications": statuses,
            "checkpoint": {"plan_digest": plan["plan_digest"], "results": dict(outcomes)},
            "automatic_apply": False, "execution": "not-performed"}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("input limit")
        payload = json.loads(raw, object_pairs_hook=_unique)
        if isinstance(payload, dict) and set(payload) == {"plan"}:
            report = review(payload["plan"])
        else:
            _object(payload, {"plan", "approvals", "checkpoint", "retry"})
            report = resume(payload["plan"], payload["approvals"], payload["checkpoint"], payload["retry"])
    except (ValueError, TypeError, OverflowError, RecursionError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
