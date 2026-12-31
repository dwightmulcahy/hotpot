"""Collect strict projected topology snapshots into a read-only exposure report."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

if __package__:
    from .audit_backend_exposure import audit, _object, _identifier, _normalize, _bool, _unique
else:
    from audit_backend_exposure import audit, _object, _identifier, _normalize, _bool, _unique

LIMIT = 256 * 1024
TOPOLOGY_FIELDS = {"project", "service", "network_mode", "networks", "published"}
OBSERVATIONS = {"proxy_listeners", "ingress_routes", "trusted_proxy_cidrs",
                "firewall_order", "credential_refs"}


def _bounded_list(value):
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("invalid list")
    return value


def _identity(value):
    _object(value, {"project", "service"})
    return (_identifier(value["project"]), _identifier(value["service"]))


def _services(records, *, runtime):
    result = {}
    instances = set()
    for record in _bounded_list(records):
        fields = TOPOLOGY_FIELDS | ({"instance", "running"} if runtime else {"dependencies"})
        _object(record, fields)
        key = _identity({k: record[k] for k in ("project", "service")})
        if key in result:
            raise ValueError("ambiguous service or replica")
        if record["network_mode"] not in ("bridge", "host", "none", "shared", "unknown"):
            raise ValueError("unknown network mode")
        _normalize("backend_networks", record["networks"])
        _normalize("proxy_listeners", record["published"])
        if runtime:
            instance = _identifier(record["instance"])
            if instance in instances:
                raise ValueError("ambiguous container identity")
            instances.add(instance)
            _bool(record["running"])
        else:
            deps = [_identity(dep) for dep in _bounded_list(record["dependencies"])]
            if len(set(deps)) != len(deps):
                raise ValueError("duplicate dependency")
        result[key] = record
    return result


def _networks(records):
    result = {}
    for record in _bounded_list(records):
        _object(record, {"id", "ipv6"})
        key = _identifier(record["id"])
        if key in result:
            raise ValueError("duplicate network")
        result[key] = _bool(record["ipv6"])
    return result


def _binding_set(record):
    return _normalize("proxy_listeners", record["published"])


def _network_set(record):
    return set(record["networks"])


def _state(planned, running):
    if planned is None or running is None:
        return "unverified"
    if (not running["running"] or planned["network_mode"] != running["network_mode"]
            or _network_set(planned) != _network_set(running)
            or _binding_set(planned) != _binding_set(running)):
        return "failed"
    if running["network_mode"] in ("unknown", "shared"):
        return "unverified"
    return "inspected"


def collect(payload):
    """Return redacted audit and digest without executing or inspecting a host."""
    _object(payload, {"schema", "capture_id", "application", "policy", "compose",
                      "runtime", "networks", "observations", "probes"})
    if type(payload["schema"]) is not int or payload["schema"] != 1:
        raise ValueError("unsupported schema")
    _identifier(payload["capture_id"])
    app = _object(payload["application"], {"backend", "proxy"})
    backend_key, proxy_key = _identity(app["backend"]), _identity(app["proxy"])
    if backend_key == proxy_key:
        raise ValueError("identical backend and proxy")
    policy = _object(payload["policy"], {"intended", "required_probes"})
    compose, runtime = _services(payload["compose"], runtime=False), _services(payload["runtime"], runtime=True)
    networks = _networks(payload["networks"])
    observed = dict(_object(payload["observations"], OBSERVATIONS, partial=True))
    for field, value in observed.items():
        _normalize(field, value)
    planned, backend = compose.get(backend_key), runtime.get(backend_key)
    planned_proxy, proxy = compose.get(proxy_key), runtime.get(proxy_key)
    checks = {"compose-backend-runtime": _state(planned, backend),
              "compose-proxy-runtime": _state(planned_proxy, proxy)}
    known_backends = [record for record in (planned, backend) if record is not None]
    if any(record["published"] for record in known_backends):
        observed["backend_published"] = True
    elif backend is not None:
        observed["backend_published"] = False
    if any(record["network_mode"] == "host" for record in known_backends):
        observed["backend_host_network"] = True
    elif backend is not None and backend["network_mode"] in ("bridge", "none"):
        observed["backend_host_network"] = False
    if backend is not None:
        attached = _network_set(backend)
        observed["backend_networks"] = backend["networks"]
        if any(networks.get(net) is True for net in attached):
            observed["ipv6_enabled"] = True
        elif attached and attached <= networks.keys():
            observed["ipv6_enabled"] = False
        if not attached or backend["network_mode"] != "bridge":
            checks["backend-private-network"] = "failed"
    # Independently observed frontend listeners must encompass every NAT binding.
    if proxy is not None and "proxy_listeners" in observed:
        if not _binding_set(proxy) <= _normalize("proxy_listeners", observed["proxy_listeners"]):
            checks["proxy-published-listeners"] = "failed"
        else:
            checks["proxy-published-listeners"] = "inspected"
    else:
        checks["proxy-published-listeners"] = "unverified"
    related = set()
    backend_networks = set().union(*(_network_set(item) for item in known_backends))
    for key, service in compose.items():
        if key in (backend_key, proxy_key):
            continue
        dependencies = {_identity(dep) for dep in service["dependencies"]}
        if backend_key in dependencies or _network_set(service) & backend_networks:
            related.add(key)
    for key, service in runtime.items():
        if _network_set(service) & backend_networks:
            related.add(key)
    if planned is not None:
        related.update(_identity(dep) for dep in planned["dependencies"])
    related.difference_update({backend_key, proxy_key})
    required = policy["required_probes"]
    if not isinstance(required, list):
        raise ValueError("invalid required probes")
    required = list(required)
    if related and "worker_connectivity" not in required:
        required.append("worker_connectivity")
    if related:
        states = {_state(compose.get(key), runtime.get(key)) for key in related}
        checks["dependency-topology"] = ("failed" if "failed" in states else
                                         "unverified" if "unverified" in states else "inspected")
    # Include the capture ID and container instances so recreation invalidates receipts.
    material = {key: value for key, value in payload.items() if key != "probes"}
    digest = hashlib.sha256(json.dumps(material, sort_keys=True, separators=(",", ":"),
                                       allow_nan=False).encode()).hexdigest()
    manifest = {"schema": 1, "snapshot": digest, "intended": policy["intended"],
                "observed": observed, "required_probes": required, "probes": payload["probes"]}
    report = audit(manifest)
    report["checks"].update(checks)
    if "failed" in checks.values():
        report["status"] = "failed"
    elif report["status"] == "verified" and "unverified" in checks.values():
        report["status"] = "unverified"
    return {**report, "snapshot": digest}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        report = collect(json.loads(data, object_pairs_hook=_unique))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
