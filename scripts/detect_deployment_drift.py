"""Compare reviewed deployment intent with explicitly provided sanitized evidence."""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time

from hotpot_common.app_registry import parse_app_registry
from scripts.audit_backend_exposure import (
    FIELDS, _bool, _identifier, _normalize, _object, _unsafe, _unique,
)

LIMIT = 256 * 1024
MAX_AGE = 300
ACTIONS = {
    "backend_published": ("critical", "review-effective-port-publication"),
    "backend_host_network": ("critical", "review-backend-network-mode"),
    "backend_networks": ("high", "review-network-attachments"),
    "proxy_listeners": ("high", "review-approved-listener-bindings"),
    "ipv6_enabled": ("high", "review-ipv6-isolation"),
    "ingress_routes": ("critical", "review-ingress-origins"),
    "trusted_proxy_cidrs": ("critical", "review-trusted-ingress-boundary"),
    "credential_refs": ("critical", "review-scoped-credential-references"),
    "firewall_order": ("critical", "review-firewall-order-and-isolation"),
    "backend_address": ("high", "review-backend-address"),
    "backend_port": ("high", "review-backend-port"),
    "running": ("high", "review-service-availability"),
}


def _endpoint(field, value):
    if field == "backend_address":
        if not isinstance(value, str) or "%" in value:
            raise ValueError("invalid address")
        return str(ipaddress.ip_address(value))
    if field == "backend_port":
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError("invalid port")
        return value
    return _bool(value)


def _facts(value):
    raw = _object(value, FIELDS | {"backend_address", "backend_port", "running"}, partial=True)
    return {key: _normalize(key, item) if key in FIELDS else _endpoint(key, item)
            for key, item in raw.items()}


def compare(registry, document, *, now):
    """Fixed-code findings: never returns raw desired or observed values."""
    _object(document, {"schema", "captured_at", "applications"})
    if type(document["schema"]) is not int or document["schema"] != 1:
        raise ValueError("unsupported schema")
    captured = document["captured_at"]
    if type(captured) is not int or captured < 0 or captured > now:
        raise ValueError("invalid capture timestamp")
    stale = now - captured > MAX_AGE
    records = document["applications"]
    if not isinstance(records, list) or len(records) > 256:
        raise ValueError("invalid applications")
    by_id = {}
    for record in records:
        _object(record, {"id", "intended", "observed"})
        ident = _identifier(record["id"])
        if ident in by_id:
            raise ValueError("duplicate application")
        policy = {k: _normalize(k, v) for k, v in _object(record["intended"], FIELDS).items()}
        by_id[ident] = (policy, _facts(record["observed"]))
    results = []
    for app in sorted(registry.apps, key=lambda item: item.instance_id):
        _identifier(app.instance_id)
        findings = []
        desired = app.desired
        record = by_id.pop(app.instance_id, None)
        if desired is None or record is None:
            findings.append({"field": "application", "status": "unknown",
                             "severity": "review", "action": "collect-reviewed-intent-and-evidence"})
        else:
            policy, facts = record
            listeners = {(listener.address, listener.port) for listener in desired.listeners}
            consistent = (policy["proxy_listeners"] == listeners
                          and policy["backend_networks"] == {desired.network})
            if not consistent:
                findings.append({"field": "intent", "status": "drift",
                                 "severity": "high", "action": "review-registry-and-policy"})
            expected = {**policy, "backend_port": desired.backend_port, "running": True}
            if desired.backend_address is not None:
                expected["backend_address"] = desired.backend_address
            for field, target in sorted(expected.items()):
                severity, action = ACTIONS[field]
                actual = facts.get(field)
                if field in FIELDS and _unsafe(field, target):
                    status = "unsafe-intent"
                elif stale or actual is None:
                    status = "unknown"
                elif actual != target or (field in FIELDS and _unsafe(field, actual)):
                    status = "drift"
                else:
                    status = "matched"
                findings.append({"field": field, "status": status,
                                 "severity": severity if status in ("drift", "unsafe-intent") else
                                 "review" if status == "unknown" else "none",
                                 "action": action if status != "matched" else "none"})
        statuses = {finding["status"] for finding in findings}
        overall = "drift" if statuses & {"drift", "unsafe-intent"} else (
            "unknown" if "unknown" in statuses else "matched")
        results.append({"id": app.instance_id, "status": overall, "findings": findings})
    return {"schema": 1, "evidence": "stale" if stale else "current",
            "applications": results, "unregistered_count": len(by_id),
            "protection": "unverified", "automatic_apply": False}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("input limit")
        payload = _object(json.loads(raw, object_pairs_hook=_unique), {"registry", "evidence"})
        registry = parse_app_registry(payload["registry"])
        report = compare(registry, payload["evidence"], now=int(time.time()))
    except (ValueError, TypeError, RuntimeError, AttributeError, OverflowError, RecursionError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(report["unregistered_count"] != 0 or any(
        app["status"] != "matched" for app in report["applications"]))


if __name__ == "__main__":
    sys.exit(main())
