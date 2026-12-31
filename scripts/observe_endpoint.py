"""Run one explicitly authorized, literal-address endpoint observation."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import time

if __package__:
    from .audit_backend_exposure import _identifier, _object, _unique
else:
    from audit_backend_exposure import _identifier, _object, _unique

LIMIT = 8192
TIMEOUT = 3
MAX_AUTH_SECONDS = 600
HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?")
PATH = re.compile(r"/[a-zA-Z0-9._~/-]{0,127}")
STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)")


def plan_digest(plan):
    """Validate the closed schema before hashing; no DNS or network access."""
    _object(plan, {"schema", "authorization_ref", "endpoint_ref", "snapshot",
                   "address", "port", "protocol", "host", "path", "issued_at", "expires_at"})
    if type(plan["schema"]) is not int or plan["schema"] != 1:
        raise ValueError("unsupported schema")
    for key in ("authorization_ref", "endpoint_ref"):
        _identifier(plan[key])
    if not isinstance(plan["snapshot"], str) or not re.fullmatch(r"[0-9a-f]{64}", plan["snapshot"]):
        raise ValueError("invalid collection digest")
    start, end = plan["issued_at"], plan["expires_at"]
    if type(start) is not int or type(end) is not int or not 0 < end - start <= MAX_AUTH_SECONDS:
        raise ValueError("invalid authorization interval")
    address = plan["address"]
    if not isinstance(address, str) or "%" in address:
        raise ValueError("literal IP address required")
    ip = ipaddress.ip_address(address)
    if (getattr(ip, "ipv4_mapped", None) is not None or ip.is_multicast or ip.is_unspecified or ip.is_link_local
            or (ip.is_reserved and not ip.is_loopback)):
        raise ValueError("unsupported unicast destination")
    if type(plan["port"]) is not int or not 1 <= plan["port"] <= 65535:
        raise ValueError("invalid port")
    protocol = plan["protocol"]
    if protocol not in ("tcp", "http-head", "https-head"):
        raise ValueError("unsupported protocol")
    host, path = plan["host"], plan["path"]
    if protocol == "tcp":
        if host is not None or path is not None:
            raise ValueError("unexpected HTTP fields")
    else:
        if not isinstance(host, str) or not HOST.fullmatch(host):
            raise ValueError("explicit DNS host required")
        if any(not label or len(label) > 63 or label[0] == "-" or label[-1] == "-"
               for label in host.split(".")):
            raise ValueError("invalid host")
        if not isinstance(path, str) or not PATH.fullmatch(path) or "//" in path:
            raise ValueError("invalid path")
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("deadline")
    return remaining


def _http_status(connection, plan, deadline):
    host = plan["host"]
    default = 443 if plan["protocol"] == "https-head" else 80
    if plan["port"] != default:
        host = f"{host}:{plan['port']}"
    request = (f"HEAD {plan['path']} HTTP/1.1\r\nHost: {host}\r\n"
               "Connection: close\r\nUser-Agent: hotpot-endpoint-check/1\r\n\r\n")
    connection.settimeout(_remaining(deadline))
    connection.sendall(request.encode("ascii"))
    line = bytearray()
    while b"\r\n" not in line and len(line) < LIMIT:
        connection.settimeout(_remaining(deadline))
        data = connection.recv(min(1024, LIMIT - len(line)))
        if not data:
            break
        line.extend(data)
    if b"\r\n" not in line:
        return {"observation": "invalid-http-response"}
    first = bytes(line).split(b"\r\n", 1)[0]
    match = STATUS.match(first)
    if not match:
        return {"observation": "invalid-http-response"}
    # Return only the status code. Redirect locations and response bodies are
    # never interpreted, retained, printed or followed.
    return {"observation": "http-response", "status_code": int(match.group(1))}


def observe(plan, authorization_digest):
    digest = plan_digest(plan)
    if not isinstance(authorization_digest, str) or authorization_digest != digest:
        return {"schema": 1, "plan_digest": digest, "observation": "authorization-required"}
    if not plan["issued_at"] <= time.time() < plan["expires_at"]:
        return {"schema": 1, "plan_digest": digest, "observation": "authorization-expired"}
    ip = ipaddress.ip_address(plan["address"])
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    address = (str(ip), plan["port"]) if ip.version == 4 else (str(ip), plan["port"], 0, 0)
    deadline = time.monotonic() + min(TIMEOUT, max(0, plan["expires_at"] - time.time()))
    base = {"schema": 1, "plan_digest": digest, "snapshot": plan["snapshot"],
            "evidence_source": "single-endpoint-observation"}
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(_remaining(deadline))
            connection.connect(address)
            if plan["protocol"] == "tcp":
                return {**base, "observation": "tcp-connected"}
            if plan["protocol"] == "https-head":
                context = ssl.create_default_context()
                connection.settimeout(_remaining(deadline))
                with context.wrap_socket(connection, server_hostname=plan["host"]) as secure:
                    return {**base, **_http_status(secure, plan, deadline)}
            return {**base, **_http_status(connection, plan, deadline)}
    except ssl.SSLError:
        return {**base, "observation": "tls-unverified"}
    except ConnectionRefusedError:
        return {**base, "observation": "connection-refused"}
    except TimeoutError:
        return {**base, "observation": "timeout"}
    except OSError:
        return {**base, "observation": "connection-unavailable"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-endpoint-sha256",
                        help="operator approval of the exact reviewed endpoint plan digest")
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        result = observe(json.loads(data, object_pairs_hook=_unique),
                         args.authorize_endpoint_sha256)
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"observation":"invalid-input"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 2 if result["observation"] in ("authorization-required", "authorization-expired") else 0


if __name__ == "__main__":
    sys.exit(main())
