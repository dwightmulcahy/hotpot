"""Offline host socket and fleet credential-reference consistency checks."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter

if __package__:
    from .audit_backend_exposure import _object, _identifier, _normalize, _unsafe, _unique
else:
    from audit_backend_exposure import _object, _identifier, _normalize, _unsafe, _unique

LIMIT = 256 * 1024
MAX_RECORDS = 256
UINT = re.compile(r"[0-9]{1,10}")


def _local_socket(raw, version):
    address, sep, port = raw.rpartition(":")
    if not sep or not UINT.fullmatch(port) or not 1 <= int(port) <= 65535:
        raise ValueError("invalid local socket")
    if address.startswith("[") and address.endswith("]"):
        address = address[1:-1]
    if address == "*":
        address = "0.0.0.0" if version == 4 else "::"
    if "%" in address:
        raise ValueError("scoped address unsupported")
    ip = ipaddress.ip_address(address)
    if ip.version != version or getattr(ip, "ipv4_mapped", None) is not None:
        raise ValueError("unexpected socket address family")
    return (str(ip), int(port))


def parse_ss(raw, version):
    """Parse only numeric, process-free ss -H -ltn -4/-6 snapshots."""
    if raw is None:
        return None
    if not isinstance(raw, str) or len(raw.encode()) > LIMIT:
        raise ValueError("invalid socket inventory")
    result = set()
    lines = raw.splitlines()
    if len(lines) > MAX_RECORDS:
        raise ValueError("socket inventory limit")
    for line in lines:
        fields = line.split()
        if (len(fields) != 5 or fields[0] != "LISTEN"
                or not UINT.fullmatch(fields[1]) or not UINT.fullmatch(fields[2])):
            raise ValueError("invalid process-free socket record")
        # The listening peer must be a wildcard. Ignore no unexpected metadata.
        if fields[4] not in ("*:*", "0.0.0.0:*", "[::]:*", ":::*"):
            raise ValueError("invalid listening peer")
        socket = _local_socket(fields[3], version)
        if socket in result:
            raise ValueError("ambiguous duplicate socket")
        result.add(socket)
    return result


def _ports(value):
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise ValueError("invalid backend port list")
    if any(type(p) is not int or not 1 <= p <= 65535 for p in value):
        raise ValueError("invalid backend port")
    if len(set(value)) != len(value):
        raise ValueError("duplicate backend port")
    return set(value)


def inspect(payload):
    """Return fixed ordered check results, not an authorization or protection verdict."""
    _object(payload, {"schema", "sockets", "applications"})
    if type(payload["schema"]) is not int or payload["schema"] != 1:
        raise ValueError("unsupported schema")
    sockets = _object(payload["sockets"], {"ipv4", "ipv6"})
    v4, v6 = parse_ss(sockets["ipv4"], 4), parse_ss(sockets["ipv6"], 6)
    actual = (v4 or set()) | (v6 or set())
    complete = v4 is not None and v6 is not None
    apps = payload["applications"]
    if not isinstance(apps, list) or not 1 <= len(apps) <= MAX_RECORDS:
        raise ValueError("invalid applications")
    normalized = []
    ids = set()
    refs = Counter()
    planned_ports = set()
    planned_listeners = set()
    for app in apps:
        _object(app, {"id", "proxy_listeners", "backend_host_ports", "credential_refs"})
        ident = _identifier(app["id"])
        if ident in ids:
            raise ValueError("duplicate application")
        ids.add(ident)
        expected = _normalize("proxy_listeners", app["proxy_listeners"])
        backend = _ports(app["backend_host_ports"])
        credentials = app["credential_refs"]
        credentials = None if credentials is None else _normalize("credential_refs", credentials)
        if credentials is not None:
            refs.update({ref for ref, _ in credentials})
        if expected & planned_listeners:
            raise ValueError("ambiguous assigned listener")
        planned_listeners.update(expected)
        planned_ports.update(port for _, port in expected)
        normalized.append((expected, backend, credentials))
    result = []
    missing_credentials = any(cred is None for _, _, cred in normalized)
    for expected, backend, credentials in normalized:
        expected_ports = {port for _, port in expected}
        actual_proxy = {(address, port) for address, port in actual if port in expected_ports}
        # Any unexpected listener is positive drift; absence needs both families.
        observed_families = {version for version, rows in ((4, v4), (6, v6)) if rows is not None}
        known_expected = {(address, port) for address, port in expected
                          if ipaddress.ip_address(address).version in observed_families}
        if actual_proxy - planned_listeners or known_expected - actual_proxy:
            listener_state = "failed"
        else:
            listener_state = "inspected" if complete and expected else "unverified"
        # An explicitly listed backend port also used by any approved proxy
        # cannot be attributed from socket metadata alone.
        ambiguous = backend & planned_ports
        forbidden = backend - planned_ports
        if any(port in forbidden for _, port in actual):
            backend_state = "failed"
        elif not complete or ambiguous or not backend:
            backend_state = "unverified"
        else:
            backend_state = "inspected"
        if credentials is None:
            credential_state = "unverified"
        elif (_unsafe("credential_refs", credentials)
              or any(refs[ref] > 1 for ref, _ in credentials)):
            credential_state = "failed"
        else:
            credential_state = "unverified" if missing_credentials else "inspected"
        result.append({"proxy-listener-addresses": listener_state,
                       "backend-host-listeners": backend_state,
                       "fleet-credential-references": credential_state})
    states = {state for row in result for state in row.values()}
    status = ("failed" if "failed" in states else
              "unverified" if "unverified" in states else "inspected")
    return {"schema": 1, "status": status, "evidence_source": "operator-supplied",
            "applications": result}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        result = inspect(json.loads(data, object_pairs_hook=_unique))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "inspected" else 1


if __name__ == "__main__":
    sys.exit(main())
