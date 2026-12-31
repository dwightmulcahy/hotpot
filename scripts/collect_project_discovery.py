"""Explicitly selected, bounded local Docker discovery; no Compose/env reads."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time

if __package__:
    from .audit_backend_exposure import _object, _unique
    from .collect_docker_topology import (
        CONTAINER_FORMAT, NETWORK_FORMAT, CAPTURE_SECONDS, MAX_RECORDS,
        _container, _ids, _json, _network, _run,
    )
    from .discover_applications import LIMIT, _observed_metadata, discover
    from .project_effective_compose import project
else:
    from audit_backend_exposure import _object, _unique
    from collect_docker_topology import (
        CONTAINER_FORMAT, NETWORK_FORMAT, CAPTURE_SECONDS, MAX_RECORDS,
        _container, _ids, _json, _network, _run,
    )
    from discover_applications import LIMIT, _observed_metadata, discover
    from project_effective_compose import project

PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
MAX_PROJECTS = 16
BASE_FIELDS = {"instance", "project", "service", "running", "mode", "configured", "published", "networks"}
DISCOVERY_FORMAT = CONTAINER_FORMAT[:-1] + (
    ',"metadata":{"image_id":{{json .Image}},"image_ref":{{json .Config.Image}},'
    '"working_dir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},'
    '"compose_files":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},'
    '"role":{{json (index .Config.Labels "io.hotpot.role")}},'
    '"app_id":{{json (index .Config.Labels "io.hotpot.instance-id")}},'
    '"managed":{{json (index .Config.Labels "io.hotpot.managed")}},'
    '"container_ports":[{{$first := true}}{{range $p, $ignored := .Config.ExposedPorts}}'
    '{{if not $first}},{{end}}{{json $p}}{{$first = false}}{{end}}],'
    '"healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}'
    '{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}'
    '{{else}}false{{end}}{{else}}false{{end}},'
    '"health_status":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},'
    '"volume_refs":[{{$first := true}}{{range .Mounts}}{{if eq .Type "volume"}}'
    '{{if not $first}},{{end}}{{json .Name}}{{$first = false}}{{end}}{{end}}],'
    '"network_addresses":[{{$first := true}}{{range $name, $details := .NetworkSettings.Networks}}'
    '{{if not $first}},{{end}}{"network":{{json $name}},"ipv4":{{json $details.IPAddress}},'
    '"ipv6":{{json $details.GlobalIPv6Address}}}{{$first = false}}{{end}}]}}'
)


def _projects(values):
    if (not isinstance(values, (list, tuple)) or not values or len(values) > MAX_PROJECTS or
            any(not isinstance(value, str) or not PROJECT.fullmatch(value) for value in values) or
            len(set(values)) != len(values)):
        raise ValueError("invalid explicit project selection")
    return sorted(values)


def _container_ids(run, projects):
    result = []
    for name in projects:
        result.extend(_ids(run(["ps", "--all", "--no-trunc", "--filter",
                               "label=com.docker.compose.project=" + name,
                               "--format", "{{json .ID}}"])))
    if len(result) > MAX_RECORDS or len(set(result)) != len(result):
        raise ValueError("ambiguous selected container identities")
    return sorted(result)


def _projected_metadata(raw, attached, raw_networks):
    fields = {"image_id", "image_ref", "working_dir", "compose_files", "role", "app_id",
              "managed", "container_ports", "healthcheck", "health_status", "volume_refs",
              "network_addresses"}
    _object(raw, fields)
    files = raw["compose_files"]
    if files in (None, ""):
        files = []
    elif isinstance(files, str):
        files = files.split(",")
    else:
        raise ValueError("invalid Compose file label")
    for field in ("working_dir", "role", "app_id"):
        if raw[field] is not None and not isinstance(raw[field], str):
            raise ValueError("invalid label projection")
    if not isinstance(raw["image_ref"], str):
        raise ValueError("invalid configured image reference")
    managed = raw["managed"]
    if managed not in (None, "", "true", "false"):
        raise ValueError("invalid management label")
    addresses = raw["network_addresses"]
    if not isinstance(addresses, list) or len(addresses) > MAX_RECORDS:
        raise ValueError("invalid address projection")
    result = []
    seen = set()
    for entry in addresses:
        _object(entry, {"network", "ipv4", "ipv6"})
        name = entry["network"]
        if not isinstance(name, str) or name in seen or any(entry[field] is not None and not isinstance(entry[field], str) for field in ("ipv4", "ipv6")):
            raise ValueError("invalid address projection")
        seen.add(name)
        if name in attached:
            result.append({"network": name, "ipv4": entry["ipv4"] or None,
                           "ipv6": entry["ipv6"] or None})
    if seen != set(raw_networks):
        raise ValueError("network address labels changed")
    volumes = raw["volume_refs"]
    if not isinstance(volumes, list) or len(volumes) > MAX_RECORDS or any(not isinstance(name, str) for name in volumes):
        raise ValueError("invalid named volume projection")
    # Multiple mount targets may use one named volume; retain the name once.
    return _observed_metadata({**raw, "compose_files": files, "managed": managed == "true",
                               "working_dir": raw["working_dir"] or None,
                               "role": raw["role"] or None, "app_id": raw["app_id"] or None,
                               "volume_refs": sorted(set(volumes)), "network_addresses": result})


def capture_projects(projects, runner=None):
    """Read only selected Compose containers and bounded network inventory."""
    projects = _projects(projects)
    deadline = time.monotonic() + CAPTURE_SECONDS
    run = runner if runner is not None else lambda args: _run(args, deadline)
    network_list = ["network", "ls", "--no-trunc", "--format", "{{json .ID}}"]
    container_ids = _container_ids(run, projects)
    network_ids = _ids(run(network_list))
    networks = {}
    for ident in network_ids:
        record = _network(_json(run(["network", "inspect", "--format", NETWORK_FORMAT, ident])), ident)
        if record["name"] in networks:
            raise ValueError("ambiguous network")
        networks[record["name"]] = record
    records = []
    seen = set()
    for ident in container_ids:
        record = _json(run(["inspect", "--type", "container", "--format", DISCOVERY_FORMAT, ident]))
        _object(record, BASE_FIELDS | {"metadata"})
        facts = _container({key: record[key] for key in BASE_FIELDS}, ident, networks)
        key = facts["project"], facts["service"]
        if facts["project"] not in projects or key in seen:
            raise ValueError("selected project labels changed or ambiguous replicas")
        seen.add(key)
        facts["metadata"] = _projected_metadata(record["metadata"], facts["networks"], record["networks"])
        records.append(facts)
    if container_ids != _container_ids(run, projects) or network_ids != _ids(run(network_list)):
        raise ValueError("inventory changed during capture")
    attached = {name for item in records for name in item["networks"]}
    return {"schema": 1, "runtime": records,
            "networks": [{"id": name, "ipv6": networks[name]["ipv6"]} for name in sorted(attached)]}


def _input():
    data = sys.stdin.buffer.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("input limit")
    return json.loads(data, object_pairs_hook=_unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", action="append", default=[], help="exact selected Compose project (repeatable)")
    parser.add_argument("--authorize-local-docker-read", action="store_true")
    parser.add_argument("--with-model", action="store_true",
                        help="read explicit pre-sanitized Compose model from stdin")
    args = parser.parse_args()
    if not args.authorize_local_docker_read:
        print('{"schema":1,"status":"authorization-required"}')
        return 2
    try:
        projects = _projects(args.project)
        compose = project(_input())["compose"] if args.with_model else []
        if any(item["project"] not in projects for item in compose):
            raise ValueError("model outside selected projects")
        result = discover({"schema": 1, "topology": capture_projects(projects), "compose": compose})
        missing = set(projects) - {item["project"] for item in result["projects"]}
        result["evidence_source"] = "local-docker-projection"
        result["selection"] = {"projects": projects, "missing_projects": sorted(missing),
                               "port_conflict_scope": "selected-projects-only"}
    except (ValueError, TypeError, RecursionError, OverflowError, OSError, subprocess.TimeoutExpired):
        print('{"schema":1,"status":"discovery-unavailable"}')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
