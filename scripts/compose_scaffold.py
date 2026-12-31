"""Generate one explicit LAN-only Hotpot scaffold and verify staged models."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import ipaddress
import json
from pathlib import PurePosixPath
import re

from .compose_port_transfer import (
    TransferError, PortTransfer, generate, validate_effective, _name, _port,
    _spans, _services, LIMIT,
)

FIELDS = {"profile", "public_ingress", "project", "backend", "proxy", "instance_id",
          "display_name", "profiles", "backend_protocol", "backend_port", "proxy_port",
          "network", "workers", "lan_cidrs", "health_path", "image", "uid", "gid",
          "registry_host_file", "collector_host_file", "policy_host_file", "data_host_dir"}
INSTANCE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
IMAGE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,200}@sha256:[0-9a-f]{64}")
HOST_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,511}")
HEALTH = re.compile(r"/[A-Za-z0-9._/-]{0,127}")


@dataclass(frozen=True)
class Scaffold:
    staged_source: str
    transfer: PortTransfer
    registry: str
    spec: dict
    definition: dict

    @property
    def candidate(self):
        return self.transfer.candidate

    @property
    def redacted_summary(self):
        return {**self.transfer.redacted_summary, "new_proxy_services": 1,
                "registry_entries": 1, "public_ingress": "disabled",
                "operator_firewall_approval_required": True}


def _paths(spec):
    paths = []
    for key in ("registry_host_file", "collector_host_file", "policy_host_file", "data_host_dir"):
        value = spec[key]
        if not isinstance(value, str) or not HOST_PATH.fullmatch(value):
            raise TransferError("explicit absolute path reference required")
        path = PurePosixPath(value)
        if str(path) != value or ".." in path.parts or value.startswith("//"):
            raise TransferError("noncanonical path reference")
        paths.append(path)
    if len(set(paths)) != 4:
        raise TransferError("path reference collision")
    if any(a in b.parents for a in paths for b in paths if a != b):
        raise TransferError("overlapping path references")


def _spec(value):
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise TransferError("unsupported scaffold fields")
    spec = deepcopy(value)
    if spec["profile"] != "lan-only" or spec["public_ingress"] != "disabled":
        raise TransferError("explicit LAN-only and disabled public ingress required")
    for key in ("project", "backend", "proxy", "network"):
        _name(spec[key])
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", spec["project"]):
        raise TransferError("invalid Compose project")
    if spec["backend"] == spec["proxy"]:
        raise TransferError("backend and proxy must differ")
    if not isinstance(spec["instance_id"], str) or not INSTANCE.fullmatch(spec["instance_id"]):
        raise TransferError("invalid registry id")
    if not isinstance(spec["display_name"], str) or not re.fullmatch(r"[A-Za-z0-9 ._-]{1,80}", spec["display_name"]) or not spec["display_name"].strip():
        raise TransferError("invalid display name")
    if spec["backend_protocol"] not in ("http", "https"):
        raise TransferError("unsupported backend protocol")
    _port(spec["backend_port"])
    _port(spec["proxy_port"])
    for key in ("uid", "gid"):
        if type(spec[key]) is not int or not 1 <= spec[key] <= 2**31 - 1:
            raise TransferError("explicit nonroot identity required")
    if not isinstance(spec["image"], str) or not IMAGE.fullmatch(spec["image"]):
        raise TransferError("immutable Hotpot image reference required")
    for key in ("profiles", "workers"):
        values = spec[key]
        if not isinstance(values, list) or len(values) > 64:
            raise TransferError("invalid bounded list")
        for item in values:
            _name(item)
        if len(set(values)) != len(values):
            raise TransferError("duplicate plan reference")
    if not spec["profiles"] or {spec["backend"], spec["proxy"]} & set(spec["workers"]):
        raise TransferError("ambiguous workers or empty profiles")
    path = spec["health_path"]
    if not isinstance(path, str) or not HEALTH.fullmatch(path) or "//" in path or ".." in path.split("/"):
        raise TransferError("unsafe health path")
    _paths(spec)
    return spec


def _lan(spec, binding):
    address = ipaddress.ip_address(binding[0])
    cidrs = spec["lan_cidrs"]
    if address.version != 4 or address.is_loopback or not address.is_private or not isinstance(cidrs, list) or not 1 <= len(cidrs) <= 64:
        raise TransferError("explicit scoped private LAN policy required")
    networks = []
    for cidr in cidrs:
        try:
            if not isinstance(cidr, str) or "/" not in cidr:
                raise ValueError()
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError:
            raise TransferError("invalid LAN CIDR") from None
        if (network.version != address.version or network.prefixlen == 0 or not network.is_private
                or network.is_loopback or network.is_multicast or network.is_link_local):
            raise TransferError("invalid scoped LAN CIDR")
        networks.append(network)
    if len(set(networks)) != len(networks) or not any(address in network for network in networks):
        raise TransferError("LAN listener does not match approved networks")
    return sorted(str(network) for network in networks)


def _mount(source, target, readonly):
    return {"type": "bind", "source": source, "target": target,
            "read_only": readonly, "bind": {"create_host_path": False}}


def _definition(spec):
    token_root = f"/run/secrets/{spec['instance_id']}"
    return {
        "image": spec["image"],
        "user": f"{spec['uid']}:{spec['gid']}",
        "init": True,
        "restart": "unless-stopped",
        "depends_on": {spec["backend"]: {"condition": "service_healthy"}},
        "environment": {
            "HOTPOT_APP_REGISTRY": "/config/apps.toml",
            "HOTPOT_INSTANCE_ID": spec["instance_id"],
            "HOTPOT_PORT": str(spec["proxy_port"]),
            "HOTPOT_BIND": "0.0.0.0",
            "HOTPOT_UPSTREAM": f"{spec['backend_protocol']}://{spec['backend']}:{spec['backend_port']}",
            "HOTPOT_CLIENT_IP_MODE": "direct",
            "HOTPOT_TRUSTED_PROXY_CIDRS": "",
        },
        "labels": {"io.hotpot.managed": "true", "io.hotpot.role": "core",
                   "io.hotpot.instance-id": spec["instance_id"]},
        "volumes": [
            _mount(spec["registry_host_file"], "/config/apps.toml", True),
            _mount(spec["collector_host_file"], token_root + "/collector_token", True),
            _mount(spec["policy_host_file"], token_root + "/policy_token", True),
            _mount(spec["data_host_dir"], "/data", False),
        ],
        "read_only": True,
        "tmpfs": ["/tmp:size=16m,mode=1777"],
        "security_opt": ["no-new-privileges:true"],
        "cap_drop": ["ALL"],
        "healthcheck": {
            "test": ["CMD", "python", "-c",
                     f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:{spec['proxy_port']}/_hotpot/live', timeout=3).read()"],
            "interval": "30s", "timeout": "5s", "retries": 3, "start_period": "10s",
        },
        "networks": [spec["network"]],
    }


def _registry(spec, binding, cidrs):
    q = json.dumps
    address, published = binding
    url_host = f"[{address}]" if ":" in address else address
    token_root = f"/run/secrets/{spec['instance_id']}"
    lines = [
        "schema_version = 2", "", "[[apps]]",
        f"id = {q(spec['instance_id'])}", f"name = {q(spec['display_name'])}",
        f"profiles = {q(spec['profiles'])}", "",
        "[apps.dashboard]", f"url = {q(f'http://{url_host}:{published}')}", "",
        "[apps.credentials]",
        f"collector_token_file = {q(token_root + '/collector_token')}",
        f"policy_token_file = {q(token_root + '/policy_token')}", "",
        "[apps.deployment]", f"service = {q(spec['proxy'])}", "",
        "[apps.deployment.desired]", f"project = {q(spec['project'])}",
        f"backend_service = {q(spec['backend'])}",
        f"backend_protocol = {q(spec['backend_protocol'])}", f"backend_port = {spec['backend_port']}",
        f"network = {q(spec['network'])}", f"workers = {q(spec['workers'])}",
        f"health_path = {q(spec['health_path'])}", "",
        "[[apps.deployment.desired.listeners]]", f"address = {q(address)}",
        f"port = {published}", 'ingress = "lan"', f"cidrs = {q(cidrs)}", "",
    ]
    return "\n".join(lines)


def generate_scaffold(source, specification):
    spec = _spec(specification)
    if (not isinstance(source, str) or len(source.encode()) > LIMIT or not source.endswith("\n")
            or "\r" in source or "\t" in source):
        raise TransferError("invalid source")
    definitions = _definition(spec)
    lines = source.splitlines(keepends=True)
    spans = _spans(lines)
    if spec["proxy"] in spans or spec["backend"] not in spans:
        raise TransferError("new proxy and existing backend required")
    insert = max(end for _, end in spans.values())
    service = [f"  {spec['proxy']}:\n"]
    service.extend(f"    {key}: {json.dumps(value, ensure_ascii=True)}\n"
                   for key, value in definitions.items())
    staged = "".join(lines[:insert] + service + lines[insert:])
    transfer = generate(staged, spec["backend"], spec["proxy"],
                        spec["backend_port"], spec["proxy_port"])
    if len(transfer.bindings) != 1:
        raise TransferError("single reviewed LAN host bookmark required")
    binding = transfer.bindings[0]
    cidrs = _lan(spec, binding)
    return Scaffold(staged, transfer, _registry(spec, binding, cidrs), spec, definitions)


def _normalized_proxy(actual, expected, spec):
    actual = dict(actual)
    # Compose may materialize the absent image command/entrypoint as null.
    # Never allow an explicit override, including an empty list/string.
    for key in ("command", "entrypoint"):
        if key in actual and actual[key] is None:
            actual.pop(key)
    if set(actual) != set(expected):
        raise TransferError("unexpected generated proxy effective fields")
    keys = set(expected) - {"depends_on", "networks", "volumes"}
    if any(actual.get(key) != expected[key] for key in keys):
        raise TransferError("generated proxy effective policy mismatch")
    networks = actual["networks"]
    if not isinstance(networks, dict) or set(networks) != {spec["network"]} or networks[spec["network"]] not in (None, {}):
        raise TransferError("generated proxy network mismatch")
    dependencies = actual["depends_on"]
    if not isinstance(dependencies, dict) or set(dependencies) != {spec["backend"]}:
        raise TransferError("generated proxy dependency mismatch")
    condition = dependencies[spec["backend"]]
    if (not isinstance(condition, dict) or set(condition) - {"condition", "required", "restart"}
            or condition.get("condition") != "service_healthy" or condition.get("required", True) is not True
            or condition.get("restart", False) is not False):
        raise TransferError("generated proxy health gate mismatch")
    volumes = actual["volumes"]
    if not isinstance(volumes, list) or len(volumes) != len(expected["volumes"]):
        raise TransferError("generated proxy scope mismatch")
    normalized = []
    for volume in volumes:
        if not isinstance(volume, dict) or set(volume) - {"type", "source", "target", "read_only", "bind"}:
            raise TransferError("generated proxy scope mismatch")
        item = dict(volume)
        item.setdefault("read_only", False)
        normalized.append(item)
    if sorted(normalized, key=lambda item: str(item.get("target"))) != sorted(expected["volumes"], key=lambda item: item["target"]):
        raise TransferError("generated proxy mount policy mismatch")


def validate_scaffold(scaffold, original, staged, candidate):
    spec = _spec(scaffold.spec)
    if (scaffold.definition != _definition(spec) or
            (scaffold.transfer.backend, scaffold.transfer.proxy, scaffold.transfer.backend_port, scaffold.transfer.proxy_port) !=
            (spec["backend"], spec["proxy"], spec["backend_port"], spec["proxy_port"]) or
            len(scaffold.transfer.bindings) != 1 or
            scaffold.registry != _registry(spec, scaffold.transfer.bindings[0], _lan(spec, scaffold.transfer.bindings[0]))):
        raise TransferError("scaffold plan changed")
    if any(model.get("name") != spec["project"] for model in (original, staged, candidate)):
        raise TransferError("effective Compose project mismatch")
    original_services, staged_services = _services(original), _services(staged)
    if spec["proxy"] in original_services or set(staged_services) != set(original_services) | {spec["proxy"]}:
        raise TransferError("unexpected staged service topology")
    stripped = deepcopy(staged)
    proxy = stripped["services"].pop(spec["proxy"])
    if stripped != original:
        raise TransferError("unrelated effective model changed during scaffold")
    backend = original_services.get(spec["backend"], {})
    healthcheck = backend.get("healthcheck")
    if (not isinstance(healthcheck, dict) or healthcheck.get("disable") or
            not isinstance(healthcheck.get("test"), list) or len(healthcheck["test"]) < 2 or
            healthcheck["test"][0] not in ("CMD", "CMD-SHELL")):
        raise TransferError("existing backend healthcheck required")
    networks = backend.get("networks")
    if not isinstance(networks, dict) or spec["network"] not in networks:
        raise TransferError("backend approved network missing")
    related = {name for name, service in original_services.items() if name != spec["backend"]
               and (spec["network"] in (service.get("networks") or {})
                    or spec["backend"] in (service.get("depends_on") or {}))}
    if related != set(spec["workers"]):
        raise TransferError("worker or dependency inventory mismatch")
    _normalized_proxy(proxy, scaffold.definition, spec)
    report = validate_effective(scaffold.transfer, staged, candidate)
    return {**scaffold.redacted_summary, "status": report["status"]}
