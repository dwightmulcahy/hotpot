"""Build a versioned discovery manifest from sanitized offline projections.

Never opens Compose files, Docker sockets, env files, or raw inspect payloads.
Discovery labels are declarations, not proof of protection.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import PurePosixPath

if __package__:
    from .audit_backend_exposure import _bool, _identifier, _listener, _object, _unique
    from .collect_docker_topology import ID, UNMANAGED, MAX_RECORDS
else:
    from audit_backend_exposure import _bool, _identifier, _listener, _object, _unique
    from collect_docker_topology import ID, UNMANAGED, MAX_RECORDS

LIMIT = 256 * 1024
ROLES = {"core", "backend", "worker", "dashboard", "dependency"}


def _items(value):
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise ValueError("invalid list")
    return value


def _refs(value, normalize=_identifier):
    result = [normalize(item) for item in _items(value)]
    if len(set(result)) != len(result):
        raise ValueError("duplicate reference")
    return result


def _path(value):
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9_. /-]{1,511}", value):
        raise ValueError("invalid path reference")
    if any(part in ("..", ".", "") for part in value[1:].split("/")):
        raise ValueError("invalid path reference")
    return str(PurePosixPath(value))


def _compose_file(value):
    path = _path(value)
    if not path.endswith((".yaml", ".yml")):
        raise ValueError("invalid Compose file reference")
    return path


def _image(value):
    if value is not None and (not isinstance(value, str) or len(value) > 255 or
            "://" in value or "//" in value or ".." in value.split("/") or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:-]*(?:@sha256:[a-f0-9]{64})?", value)):
        raise ValueError("invalid image reference")
    return value


def _port(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}/(?:tcp|udp|sctp)", value):
        raise ValueError("invalid declared container port")
    number, protocol = value.split("/")
    if not 1 <= int(number) <= 65535:
        raise ValueError("invalid declared container port")
    return f"{int(number)}/{protocol}"


def _service(value):
    _object(value, {"service", "role", "app_id", "managed", "depends_on", "image",
                    "container_ports", "healthcheck", "volume_refs"})
    service = _identifier(value["service"])
    role = value["role"]
    app = value["app_id"]
    managed = _bool(value["managed"])
    if role is not None and (not isinstance(role, str) or role not in ROLES):
        raise ValueError("invalid projected role")
    if app is not None:
        _identifier(app)
        if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', app):
            raise ValueError('invalid application identity')
    if role == "dashboard" and app is not None:
        raise ValueError("ambiguous dashboard identity")
    if role == "core" and not managed:
        raise ValueError("core must be declared managed")
    dependencies = sorted(_refs(value["depends_on"]))
    if service in dependencies:
        raise ValueError("self dependency")
    return {"service": service, "role": role, "app_id": app, "managed": managed,
            "depends_on": dependencies, "image": _image(value["image"]),
            "container_ports": sorted(_refs(value["container_ports"], _port)),
            "healthcheck": _bool(value["healthcheck"]),
            "volume_refs": sorted(_refs(value["volume_refs"]))}


def _compose(value):
    _object(value, {"project", "working_dir", "compose_files", "services"})
    project = _identifier(value["project"])
    if project == UNMANAGED:
        raise ValueError("reserved project")
    working_dir = value["working_dir"]
    if working_dir is not None:
        working_dir = _path(working_dir)
    files = _refs(value["compose_files"], _compose_file)
    services = {}
    for item in _items(value["services"]):
        service = _service(item)
        name = service["service"]
        if name in services:
            raise ValueError("duplicate service")
        services[name] = service
    return project, {"working_dir": working_dir, "compose_files": files,
                     "services": services}


def _observed_metadata(value):
    _object(value, {"image_id", "image_ref", "working_dir", "compose_files", "role", "app_id",
                    "managed", "container_ports", "healthcheck", "health_status",
                    "volume_refs", "network_addresses"})
    image_id = value["image_id"]
    if not isinstance(image_id, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise ValueError("invalid runtime image identity")
    working_dir = value["working_dir"]
    if working_dir is not None:
        working_dir = _path(working_dir)
    role = value["role"]
    if role is not None and (not isinstance(role, str) or role not in ROLES):
        raise ValueError("invalid observed role")
    app = value["app_id"]
    if app is not None:
        _identifier(app)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", app):
            raise ValueError("invalid observed application identity")
    health = value["health_status"]
    if health not in (None, "healthy", "unhealthy", "starting", "none"):
        raise ValueError("invalid health status")
    addresses = {}
    for entry in _items(value["network_addresses"]):
        _object(entry, {"network", "ipv4", "ipv6"})
        name = _identifier(entry["network"])
        if name in addresses:
            raise ValueError("duplicate network address entry")
        normalized = []
        for version, field in ((4, "ipv4"), (6, "ipv6")):
            raw = entry[field]
            if raw is None:
                normalized.append(None)
                continue
            if not isinstance(raw, str) or "%" in raw:
                raise ValueError("invalid network address")
            address = ipaddress.ip_address(raw)
            if address.version != version:
                raise ValueError("invalid network address family")
            normalized.append(str(address))
        addresses[name] = {"network": name, "ipv4": normalized[0], "ipv6": normalized[1]}
    return {"image_id": image_id, "image_ref": _image(value["image_ref"]),
            "working_dir": working_dir, "compose_files": _refs(value["compose_files"], _compose_file),
            "role": role, "app_id": app, "managed": _bool(value["managed"]),
            "container_ports": sorted(_refs(value["container_ports"], _port)),
            "healthcheck": _bool(value["healthcheck"]), "health_status": health,
            "volume_refs": sorted(_refs(value["volume_refs"])),
            "network_addresses": [entry for _, entry in sorted(addresses.items())]}


def _runtime(value, networks):
    required = {"project", "service", "instance", "running", "network_mode", "networks", "published"}
    _object(value, required | {"metadata"}, partial=True)
    if not required <= value.keys():
        raise ValueError("missing runtime fields")
    project, service = _identifier(value["project"]), _identifier(value["service"])
    instance = value["instance"]
    if not isinstance(instance, str) or not ID.fullmatch(instance):
        raise ValueError("invalid runtime identity")
    if project == UNMANAGED and service != instance:
        raise ValueError("invalid unmanaged identity")
    mode = value["network_mode"]
    if mode not in ("host", "none", "bridge", "shared", "unknown"):
        raise ValueError("invalid network mode")
    attached = sorted(_refs(value["networks"]))
    if set(attached) - networks.keys():
        raise ValueError("unresolved runtime network")
    ports = sorted(_refs(value["published"], _listener))
    result = {"project": project, "service": service, "instance": instance,
              "running": _bool(value["running"]), "network_mode": mode,
              "networks": attached, "published": [{"address": host, "port": port}
                                                  for host, port in ports]}
    if "metadata" in value:
        metadata = _observed_metadata(value["metadata"])
        if {entry["network"] for entry in metadata["network_addresses"]} != set(attached):
            raise ValueError("network address references disagree")
        result["metadata"] = metadata
    return result


def discover(document):
    """Return deterministic candidate records and unresolved references."""
    _object(document, {"schema", "topology", "compose"})
    topology = _object(document["topology"], {"schema", "runtime", "networks"})
    if any(type(v) is not int or v != 1 for v in (document["schema"], topology["schema"])):
        raise ValueError("unsupported schema")
    networks = {}
    for item in _items(topology["networks"]):
        _object(item, {"id", "ipv6"})
        ident = _identifier(item["id"])
        if ident in networks:
            raise ValueError("duplicate network")
        networks[ident] = _bool(item["ipv6"])
    projects = {}
    for item in _items(document["compose"]):
        project, model = _compose(item)
        if project in projects:
            raise ValueError("duplicate project")
        projects[project] = model
    runtime = {}
    instances = set()
    for item in _items(topology["runtime"]):
        fact = _runtime(item, networks)
        key = fact["project"], fact["service"]
        if key in runtime or fact["instance"] in instances:
            raise ValueError("ambiguous runtime identity")
        runtime[key] = fact
        instances.add(fact["instance"])

    observed_projects = {project for project, _ in runtime}
    result_projects = []
    applications = {}
    for project in sorted(observed_projects | projects.keys()):
        model = projects.get(project)
        model_services = model["services"] if model else {}
        observed = {name for p, name in runtime if p == project}
        reasons = set()
        if model is None:
            reasons.add("missing-compose-projection")
        elif not model["compose_files"] or model["working_dir"] is None:
            reasons.add("missing-compose-references")
        refs = {(runtime[(project, name)]["metadata"]["working_dir"],
                 tuple(runtime[(project, name)]["metadata"]["compose_files"]))
                for name in observed if "metadata" in runtime[(project, name)]}
        working_dir = model["working_dir"] if model else None
        compose_files = model["compose_files"] if model else []
        if len(refs) > 1:
            reasons.add("conflicting-compose-references")
        elif refs:
            observed_dir, observed_files = next(iter(refs))
            if model is None:
                working_dir, compose_files = observed_dir, list(observed_files)
            elif (observed_dir, list(observed_files)) != (working_dir, compose_files):
                reasons.add("compose-reference-mismatch")
        services = []
        for name in sorted(observed | model_services.keys()):
            declared = model_services.get(name)
            fact = runtime.get((project, name))
            metadata = fact.get("metadata") if fact else None
            if declared is None:
                reasons.add("unmapped-runtime-service")
                if metadata and metadata["app_id"] is not None:
                    applications.setdefault(metadata["app_id"], []).append(
                        {"project": project, "service": name, "role": metadata["role"]})
            else:
                if metadata and ((metadata["role"] is not None and metadata["role"] != declared["role"]) or
                                 (metadata["app_id"] is not None and metadata["app_id"] != declared["app_id"]) or
                                 metadata["managed"] != declared["managed"]):
                    reasons.add("observed-label-mismatch")
                if set(declared["depends_on"]) - model_services.keys():
                    reasons.add("unresolved-service-dependency")
                if declared["role"] is None or (declared["role"] in ("backend", "core", "worker") and declared["app_id"] is None):
                    reasons.add("unclassified-service")
                if declared["app_id"] is not None:
                    applications.setdefault(declared["app_id"], []).append(
                        {"project": project, "service": name, "role": declared["role"]}
                    )
            if fact is None:
                reasons.add("service-runtime-unknown")
            services.append({"service": name, "declared": declared, "runtime": fact})
        status = "unmanaged" if project == UNMANAGED else "needs-input" if reasons else "candidate"
        result_projects.append({"project": project, "status": status, "reasons": sorted(reasons),
                                "working_dir": working_dir, "compose_files": compose_files,
                                "services": services})
    project_states = {item['project']: item['status'] for item in result_projects}
    app_records = []
    for app, members in sorted(applications.items()):
        roles = [member["role"] for member in members]
        reasons = []
        if roles.count("backend") != 1:
            reasons.append("ambiguous-backend")
        if roles.count("core") != 1:
            reasons.append("ambiguous-core")
        if any(member["role"] is None for member in members):
            reasons.append("unclassified-member")
        if any(project_states[member['project']] != 'candidate' for member in members):
            reasons.append("unresolved-project")
        app_records.append({"id": app, "members": members,
                            "status": "needs-input" if reasons else "candidate",
                            "reasons": reasons})
    conflicts = []
    bindings = [(key, ipaddress.ip_address(port['address']), port['port'])
                for key, fact in sorted(runtime.items()) for port in fact['published']]
    if len(bindings) > MAX_RECORDS * 4:
        raise ValueError('total binding limit')
    for i, (first, address, port) in enumerate(bindings):
        for other, alternate, number in bindings[i + 1:]:
            if first != other and port == number and address.version == alternate.version and (address == alternate or address.is_unspecified or alternate.is_unspecified):
                conflicts.append({'first': list(first), 'second': list(other), 'port': port})
                if len(conflicts) > MAX_RECORDS:
                    raise ValueError('port conflict limit')
    return {"schema": 1, "evidence_source": "offline-projections",
            "protection": "unverified", "projects": result_projects,
            "applications": app_records,
            "potential_port_conflicts": conflicts,
            "networks": [{"id": key, "ipv6": value} for key, value in sorted(networks.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        report = discover(json.loads(data, object_pairs_hook=_unique))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
