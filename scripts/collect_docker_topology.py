"""Read-only projection of an explicitly authorized local Docker inventory."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import selectors
import subprocess
import sys
import time

if __package__:
    from .audit_backend_exposure import _bool, _identifier, _object, _unique
else:
    from audit_backend_exposure import _bool, _identifier, _object, _unique

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
ID = re.compile(r"[0-9a-f]{64}")
UNMANAGED = "hotpot-unmanaged-inventory"
MAX_RECORDS = 256
MAX_OUTPUT = 256 * 1024
CAPTURE_SECONDS = 60
COMMAND_SECONDS = 5
CONTAINER_FORMAT = (
    '{"instance":{{json .Id}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"running":{{json .State.Running}},'
    '"mode":{{json .HostConfig.NetworkMode}},'
    '"configured":{{json .HostConfig.PortBindings}},'
    '"published":{{json .NetworkSettings.Ports}},'
    '"networks":[{{$first := true}}{{range $name, $ignored := .NetworkSettings.Networks}}'
    '{{if not $first}},{{end}}{{json $name}}{{$first = false}}{{end}}]}'
)
NETWORK_FORMAT = (
    '{"instance":{{json .Id}},"name":{{json .Name}},'
    '"driver":{{json .Driver}},"ipv6":{{json .EnableIPv6}}}'
)


def _run(args, deadline):
    remaining = min(COMMAND_SECONDS, deadline - time.monotonic())
    if remaining <= 0:
        raise ValueError("inventory deadline")
    end = time.monotonic() + remaining
    env = {"PATH": "/usr/local/bin:" + os.defpath, "LC_ALL": "C"}
    with subprocess.Popen([*DOCKER, *args], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as child:
        try:
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    wait = end - time.monotonic()
                    if wait <= 0 or not selector.select(wait):
                        raise ValueError("inventory command timeout")
                    block = os.read(child.stdout.fileno(), 8192)
                    if not block:
                        break
                    output.extend(block)
                    if len(output) > MAX_OUTPUT:
                        raise ValueError("inventory output limit")
            if child.wait(timeout=max(0, end - time.monotonic())):
                raise ValueError("inventory command failed")
            return bytes(output)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def _json(data):
    if not isinstance(data, bytes) or len(data) > MAX_OUTPUT:
        raise ValueError("inventory output limit")
    return json.loads(data, object_pairs_hook=_unique)


def _ids(data):
    if not isinstance(data, bytes) or len(data) > MAX_OUTPUT:
        raise ValueError("inventory output limit")
    ids = [_json(line) for line in data.splitlines()]
    if (len(ids) > MAX_RECORDS or
            any(not isinstance(value, str) or not ID.fullmatch(value) for value in ids) or
            len(set(ids)) != len(ids)):
        raise ValueError("invalid inventory identifiers")
    return sorted(ids)


def _network(record, expected):
    _object(record, {"instance", "name", "driver", "ipv6"})
    if record["instance"] != expected:
        raise ValueError("network changed")
    _identifier(record["name"])
    _identifier(record["driver"])
    _bool(record["ipv6"])
    return record


def _ports(port_map, *, dynamic=False):
    if port_map is None:
        return {}
    if not isinstance(port_map, dict) or len(port_map) > MAX_RECORDS:
        raise ValueError("invalid port map")
    result = {}
    count = 0
    for container_port, bindings in port_map.items():
        if (not re.fullmatch(r"[0-9]{1,5}/(?:tcp|udp|sctp)", container_port)
                or not 1 <= int(container_port.split("/")[0]) <= 65535):
            raise ValueError("invalid container port")
        if bindings is None:
            continue
        if not isinstance(bindings, list):
            raise ValueError("invalid bindings")
        for binding in bindings:
            _object(binding, {"HostIp", "HostPort"})
            ip, port = binding["HostIp"], binding["HostPort"]
            if (not isinstance(ip, str) or "%" in ip or not isinstance(port, str)
                    or (port != "" and (not re.fullmatch(r"[0-9]{1,5}", port)
                                         or not 1 <= int(port) <= 65535))):
                raise ValueError("unresolved binding")
            if not port and not dynamic:
                raise ValueError("unresolved dynamic binding")
            address = str(ipaddress.ip_address(ip)) if ip else ""
            result.setdefault(container_port, set()).add((address, int(port) if port else 0))
            count += 1
            if count > MAX_RECORDS:
                raise ValueError("binding limit")
    return result


def _bindings(record, running):
    actual = _ports(record["published"])
    configured = _ports(record["configured"], dynamic=running and bool(actual))
    if running and actual:
        for key, bindings in configured.items():
            for address, port in bindings:
                if not any((not address or address == bound) and (not port or port == number)
                           for bound, number in actual.get(key, set())):
                    raise ValueError("configured and actual bindings disagree")
        source = actual
    else:
        source = {k: actual.get(k, set()) | configured.get(k, set())
                  for k in actual.keys() | configured.keys()}
    expanded = {(address, port) for bindings in source.values() for ip, port in bindings
                for address in ((ip,) if ip else ("0.0.0.0", "::"))}
    if len(expanded) > MAX_RECORDS:
        raise ValueError("expanded binding limit")
    return [{"address": address, "port": port} for address, port in sorted(expanded)]


def _container(record, expected, networks):
    _object(record, {"instance", "project", "service", "running", "mode",
                     "configured", "published", "networks"})
    if record["instance"] != expected:
        raise ValueError("container changed")
    project, service = record["project"], record["service"]
    if project in (None, "") and service in (None, ""):
        project, service = UNMANAGED, expected
    elif not project or not service or project == UNMANAGED:
        raise ValueError("ambiguous compose labels")
    _identifier(project)
    _identifier(service)
    running = _bool(record["running"])
    mode = record["mode"]
    if not isinstance(mode, str):
        raise ValueError("invalid network mode")
    attached = record["networks"]
    if (not isinstance(attached, list) or len(attached) > MAX_RECORDS or
            any(not isinstance(name, str) or name not in networks for name in attached) or
            len(set(attached)) != len(attached)):
        raise ValueError("unresolved network attachment")
    drivers = {networks[name]["driver"] for name in attached}
    if mode in ("none", "host") and drivers <= {mode if mode == "host" else "null"}:
        attached = []
    elif mode.startswith("container:") or mode.startswith("service:"):
        mode = "shared"
    elif drivers == {"bridge"} and mode not in ("none", "host"):
        mode = "bridge"
    else:
        mode = "unknown"
    return {"project": project, "service": service, "instance": expected,
            "running": running, "network_mode": mode, "networks": sorted(attached),
            "published": _bindings(record, running)}


def capture(runner=None):
    """Return allowlisted metadata; call only after local operator approval."""
    deadline = time.monotonic() + CAPTURE_SECONDS
    run = runner if runner is not None else lambda args: _run(args, deadline)
    container_list = ["ps", "--all", "--no-trunc", "--format", "{{json .ID}}"]
    network_list = ["network", "ls", "--no-trunc", "--format", "{{json .ID}}"]
    container_ids, network_ids = _ids(run(container_list)), _ids(run(network_list))
    networks = {}
    for ident in network_ids:
        record = _network(_json(run(["network", "inspect", "--format", NETWORK_FORMAT, ident])), ident)
        if record["name"] in networks:
            raise ValueError("ambiguous network name")
        networks[record["name"]] = record
    records = []
    seen = set()
    for ident in container_ids:
        record = _container(_json(run(["inspect", "--type", "container", "--format",
                                       CONTAINER_FORMAT, ident])), ident, networks)
        key = (record["project"], record["service"])
        if key in seen:
            raise ValueError("ambiguous compose replicas")
        seen.add(key)
        records.append(record)
    if container_ids != _ids(run(container_list)) or network_ids != _ids(run(network_list)):
        raise ValueError("inventory changed during capture")
    return {"schema": 1, "runtime": records,
            "networks": [{"id": name, "ipv6": record["ipv6"]}
                         for name, record in sorted(networks.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-local-docker-read", action="store_true",
                        help="explicitly approve read-only inspection of the local Docker socket")
    args = parser.parse_args()
    if not args.authorize_local_docker_read:
        print('{"schema":1,"status":"authorization-required"}')
        return 2
    try:
        result = capture()
    except (ValueError, TypeError, RecursionError, OverflowError, OSError, subprocess.TimeoutExpired):
        print('{"schema":1,"status":"inventory-unavailable"}')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
