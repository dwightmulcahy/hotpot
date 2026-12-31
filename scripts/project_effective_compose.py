"""Project a deliberately sanitized effective Compose subset, without host access."""
from __future__ import annotations

import argparse
import json
import sys

if __package__:
    from .audit_backend_exposure import _bool, _identifier, _object, _unique
    from .discover_applications import LIMIT, ROLES, _compose, _items, _port
else:
    from audit_backend_exposure import _bool, _identifier, _object, _unique
    from discover_applications import LIMIT, ROLES, _compose, _items, _port

SERVICE_FIELDS = {"image", "labels", "depends_on", "ports", "expose", "volumes", "healthcheck"}
LABEL_FIELDS = {"io.hotpot.managed", "io.hotpot.role", "io.hotpot.instance-id"}
CONFIG_FIELDS = {"name", "services", "volumes"}


def _mapping(value):
    if not isinstance(value, dict) or len(value) > 256:
        raise ValueError("invalid mapping")
    return value


def _labels(value):
    raw = _object(value, LABEL_FIELDS, partial=True)
    managed = raw.get("io.hotpot.managed", "false")
    if managed not in ("true", "false"):
        raise ValueError("invalid managed label")
    role = raw.get("io.hotpot.role")
    if role is not None and (not isinstance(role, str) or role not in ROLES):
        raise ValueError("unsupported role label")
    app = raw.get("io.hotpot.instance-id")
    if app is not None:
        _identifier(app)
    return managed == "true", role, app


def _dependencies(value):
    names = []
    for name, properties in _mapping(value).items():
        _identifier(name)
        raw = _object(properties, {"condition", "required", "restart"}, partial=True)
        if raw.get("condition", "service_started") not in (
            "service_started", "service_healthy", "service_completed_successfully"
        ):
            raise ValueError("invalid dependency condition")
        for flag in ("required", "restart"):
            if flag in raw:
                _bool(raw[flag])
        names.append(name)
    return sorted(names)


def _exposed_port(value):
    if not isinstance(value, str):
        raise ValueError("invalid exposed port")
    return _port(value if "/" in value else value + "/tcp")


def _ports(service):
    result = {_exposed_port(value) for value in _items(service.get("expose", []))}
    for value in _items(service.get("ports", [])):
        # Only target/protocol belong in the sanitized projection; the observed
        # host publishing evidence comes separately from the topology collector.
        raw = _object(value, {"target", "protocol"}, partial=True)
        target = raw.get("target")
        if type(target) is not int or not 1 <= target <= 65535:
            raise ValueError("invalid port target")
        protocol = raw.get("protocol", "tcp")
        if protocol not in ("tcp", "udp", "sctp"):
            raise ValueError("invalid port protocol")
        result.add(_port(f"{target}/{protocol}"))
    return sorted(result)


def _health(value):
    if value is None:
        return False
    raw = _object(value, {"present", "disable"})
    present, disabled = _bool(raw["present"]), _bool(raw["disable"])
    return present and not disabled


def _volume_declarations(value):
    names = set()
    for name, metadata in _mapping(value).items():
        _identifier(name)
        raw = _object(metadata, {"name", "external"}, partial=True)
        if "name" in raw:
            _identifier(raw["name"])
        if "external" in raw:
            _bool(raw["external"])
        names.add(name)
    return names


def _volume_refs(value, names):
    result = set()
    for item in _items(value):
        raw = _object(item, {"type", "source"}, partial=True)
        kind = raw.get("type")
        if kind not in ("volume", "bind", "tmpfs"):
            raise ValueError("unsupported mount type")
        source = raw.get("source")
        if kind != "volume":
            if "source" in raw:
                raise ValueError("bind and tmpfs sources must be omitted")
            continue
        if source is not None:
            _identifier(source)
            if source not in names:
                raise ValueError("undeclared named volume")
            result.add(source)
    return sorted(result)


def _project(value):
    raw = _object(value, {"project", "working_dir", "compose_files", "config"})
    config = _object(raw["config"], CONFIG_FIELDS, partial=True)
    if config.get("name", raw["project"]) != raw["project"]:
        raise ValueError("conflicting project names")
    project = _identifier(raw["project"])
    names = _volume_declarations(config.get("volumes", {}))
    services = []
    for name, service in _mapping(config.get("services")).items():
        _identifier(name)
        _object(service, SERVICE_FIELDS, partial=True)
        managed, role, app = _labels(service.get("labels", {}))
        services.append({
            "service": name, "role": role, "app_id": app, "managed": managed,
            "depends_on": _dependencies(service.get("depends_on", {})),
            "image": service.get("image"),
            "container_ports": _ports(service),
            "healthcheck": _health(service.get("healthcheck")),
            "volume_refs": _volume_refs(service.get("volumes", []), names),
        })
    # Validate against the exact existing discovery schema. Never convert a
    # declared image reference to an observed/immutable runtime image ID.
    ident, normalized = _compose({
        "project": project, "working_dir": raw["working_dir"],
        "compose_files": raw["compose_files"], "services": services,
    })
    return {"project": ident, "working_dir": normalized["working_dir"],
            "compose_files": normalized["compose_files"],
            "services": [item for _, item in sorted(normalized["services"].items())]}


def project(document):
    """Accept only the documented pre-sanitized subset; refuse unknown fields."""
    _object(document, {"schema", "projects"})
    if type(document["schema"]) is not int or document["schema"] != 1:
        raise ValueError("unsupported schema")
    result = {}
    total_services = 0
    for item in _items(document["projects"]):
        projected = _project(item)
        if projected["project"] in result:
            raise ValueError("duplicate project")
        total_services += len(projected["services"])
        if total_services > 256:
            raise ValueError("service count limit")
        result[projected["project"]] = projected
    return {"schema": 1, "compose": [value for _, value in sorted(result.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("input limit")
        result = project(json.loads(data, object_pairs_hook=_unique))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
