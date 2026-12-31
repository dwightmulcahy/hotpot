"""Generate an offline LAN-only QNAP-style host-network core scaffold."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import ipaddress
import json
import re

from .compose_port_transfer import (
    TransferError, LIMIT, PORT_BLOCK, PORT_LINE, _binding, _properties, _spans,
    _services, _target_bindings, _ports, _published,
)
from .compose_scaffold import _spec, _lan, _definition, _registry, _normalized_proxy

ALLOCATION_FIELDS = {"subnet", "gateway", "dynamic_pool", "target", "previous_address",
                     "static_address", "reason", "unchanged_assignments"}
BRIDGE = re.compile(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}")


@dataclass(frozen=True)
class QnapScaffold:
    candidate: str
    registry: str
    spec: dict
    allocation: dict
    bridge_name: str
    binding: tuple[str, int]
    definition: dict

    @property
    def redacted_summary(self):
        return {"status": "candidate-unvalidated", "backend_bindings_removed": 1,
                "proxy_host_mode_services_added": 1, "backend_static_address_planned": True,
                "registry_entries": 1, "public_ingress": "disabled",
                "physical_qnap_firewall_approval_required": True}


def _canonical_ip(value):
    try:
        address = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        address = None
    if address is None or str(address) != value:
        raise TransferError("canonical allocated IPv4 required")
    return address


def _canonical_network(value):
    try:
        network = ipaddress.IPv4Network(value, strict=True) if isinstance(value, str) and "/" in value else None
    except ValueError:
        network = None
    if network is None or str(network) != value:
        raise TransferError("canonical allocation subnet required")
    return network


def _allocation(value, spec):
    """Validate the serialized #117 StaticAddressPlan contract, not a new allocation."""
    if not isinstance(value, dict) or set(value) != ALLOCATION_FIELDS:
        raise TransferError("exact static allocation plan required")
    plan = deepcopy(value)
    subnet = _canonical_network(plan["subnet"])
    pool = _canonical_network(plan["dynamic_pool"])
    gateway = _canonical_ip(plan["gateway"])
    old = _canonical_ip(plan["previous_address"])
    static = _canonical_ip(plan["static_address"])
    if (plan["target"] != spec["backend"] or
            plan["reason"] not in ("explicit-preferred", "preserved-existing-address", "allocated-highest-free") or
            (plan["reason"] == "preserved-existing-address" and static != old)):
        raise TransferError("allocation target mismatch")
    if (not pool.subnet_of(subnet) or pool == subnet or
            any(not subnet.network_address < address < subnet.broadcast_address for address in (gateway, old, static))
            or gateway in (old, static) or static in pool):
        raise TransferError("unsafe static allocation")
    assignments = plan["unchanged_assignments"]
    if not isinstance(assignments, (list, tuple)) or len(assignments) > 4096:
        raise TransferError("invalid unchanged assignment inventory")
    owners, addresses = set(), set()
    for item in assignments:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise TransferError("invalid unchanged assignment")
        owner, raw = item
        if not isinstance(owner, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", owner):
            raise TransferError("invalid assignment identity")
        address = _canonical_ip(raw)
        if (owner == spec["backend"] or owner in owners or address in addresses
                or address in (gateway, old, static) or
                not subnet.network_address < address < subnet.broadcast_address):
            raise TransferError("conflicting unchanged assignment")
        owners.add(owner)
        addresses.add(address)
    if not set(spec["workers"]) <= owners:
        raise TransferError("missing worker allocation evidence")
    return plan


def _qnap_definition(spec, allocation, binding):
    result = _definition(spec)
    result.pop("networks")
    result["network_mode"] = "host"
    env = result["environment"]
    env["HOTPOT_BIND"] = binding[0]
    env["HOTPOT_PORT"] = str(binding[1])
    env["HOTPOT_UPSTREAM"] = f"{spec['backend_protocol']}://{allocation['static_address']}:{spec['backend_port']}"
    result["healthcheck"]["test"][-1] = (
        f"import urllib.request; urllib.request.urlopen('http://{binding[0]}:{binding[1]}/_hotpot/live', timeout=3).read()"
    )
    return result


def _qnap_registry(spec, allocation, binding, cidrs):
    registry = _registry(spec, binding, cidrs)
    needle = f"network = {json.dumps(spec['network'])}\n"
    replacement = needle + f"backend_address = {json.dumps(allocation['static_address'])}\n"
    return registry.replace(needle, replacement, 1)


def generate_qnap_scaffold(source, specification, allocation_plan, bridge_name):
    spec = _spec(specification)
    allocation = _allocation(allocation_plan, spec)
    if not isinstance(bridge_name, str) or not BRIDGE.fullmatch(bridge_name):
        raise TransferError("explicit existing bridge interface required")
    if (not isinstance(source, str) or len(source.encode()) > LIMIT or not source.endswith("\n")
            or "\r" in source or "\t" in source):
        raise TransferError("unsupported QNAP source")
    lines = source.splitlines(keepends=True)
    if any(line.startswith(("---", "...", "%")) for line in lines):
        raise TransferError("unsupported QNAP document syntax")
    spans = _spans(lines)
    if spec["backend"] not in spans or spec["proxy"] in spans:
        raise TransferError("existing backend and new core required")
    properties = _properties(lines, spans[spec["backend"]])
    if not {"ports", "networks"} <= properties.keys() or "network_mode" in properties:
        raise TransferError("explicit backend port and network required")
    begin, netline = properties["ports"], properties["networks"]
    if not PORT_BLOCK.fullmatch(lines[begin]):
        raise TransferError("unsupported backend port block")
    end = begin + 1
    while end < spans[spec["backend"]][1] and lines[end].startswith("      #"):
        end += 1
    match = PORT_LINE.fullmatch(lines[end]) if end < spans[spec["backend"]][1] else None
    if match is None:
        raise TransferError("single explicit backend binding required")
    binding, _ = _binding(match.group("mapping"), spec["backend_port"])
    end += 1
    for line in lines[end:spans[spec["backend"]][1]]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("     "):
            raise TransferError("additional or unsupported backend port binding")
        break
    if spec["proxy_port"] != binding[1]:
        raise TransferError("host-network core must retain existing host port")
    cidrs = _lan(spec, binding)
    if any(_canonical_network(allocation["subnet"]).overlaps(ipaddress.IPv4Network(cidr)) for cidr in cidrs):
        raise TransferError("backend bridge overlaps approved LAN")
    network_pattern = re.compile(r"    networks: *\[" + re.escape(spec["network"]) + r"\] *(?P<comment>#.*)?\n")
    current = network_pattern.fullmatch(lines[netline])
    if current is None:
        raise TransferError("single direct inline backend network required")
    for line in lines[netline + 1:spans[spec["backend"]][1]]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("     "):
            raise TransferError("unsupported nested backend network content")
        break
    comment = (" " + current.group("comment")) if current.group("comment") else ""
    new_network = (f"    networks:{comment}\n"
                   f"      {spec['network']}:\n"
                   f"        ipv4_address: {json.dumps(allocation['static_address'])}\n")
    definitions = _qnap_definition(spec, allocation, binding)
    service = [f"  {spec['proxy']}:\n"]
    service.extend(f"    {key}: {json.dumps(value, ensure_ascii=True)}\n"
                   for key, value in definitions.items())
    insert = max(stop for _, stop in spans.values())
    result = []
    for index, line in enumerate(lines):
        if index == insert:
            result.extend(service)
        if begin <= index < end:
            continue
        result.append(new_network if index == netline else line)
    if insert == len(lines):
        result.extend(service)
    return QnapScaffold("".join(result), _qnap_registry(spec, allocation, binding, cidrs),
                        spec, allocation, bridge_name, binding, definitions)


def _check_bridge(model, spec, allocation, bridge):
    networks = model.get("networks")
    network = networks.get(spec["network"]) if isinstance(networks, dict) else None
    if (not isinstance(network, dict) or network.get("driver", "bridge") != "bridge"
            or network.get("external") or network.get("enable_ipv6", False) is not False):
        raise TransferError("unsupported QNAP bridge network")
    options = network.get("driver_opts")
    if not isinstance(options, dict) or options.get("com.docker.network.bridge.name") != bridge:
        raise TransferError("named bridge effective configuration mismatch")
    ipam = network.get("ipam")
    if not isinstance(ipam, dict) or ipam.get("driver", "default") != "default":
        raise TransferError("unsupported effective IPAM")
    config = ipam.get("config")
    expected = {"subnet": allocation["subnet"], "gateway": allocation["gateway"],
                "ip_range": allocation["dynamic_pool"]}
    if config != [expected]:
        raise TransferError("effective subnet, gateway or dynamic pool mismatch")


def validate_qnap_scaffold(scaffold, before, after):
    spec = _spec(scaffold.spec)
    allocation = _allocation(scaffold.allocation, spec)
    if (spec["proxy_port"] != scaffold.binding[1] or
            any(_canonical_network(allocation["subnet"]).overlaps(ipaddress.IPv4Network(cidr)) for cidr in _lan(spec, scaffold.binding)) or
            scaffold.definition != _qnap_definition(spec, allocation, scaffold.binding)
            or scaffold.registry != _qnap_registry(spec, allocation, scaffold.binding, _lan(spec, scaffold.binding))):
        raise TransferError("QNAP scaffold plan changed")
    if any(model.get("name") != spec["project"] for model in (before, after)):
        raise TransferError("effective Compose project mismatch")
    pre, post = _services(before), _services(after)
    if spec["backend"] not in pre or spec["proxy"] in pre or set(post) != set(pre) | {spec["proxy"]}:
        raise TransferError("unexpected effective service topology")
    backend, replacement = pre[spec["backend"]], post[spec["backend"]]
    if _target_bindings(backend, spec["backend_port"]) != [scaffold.binding] or _ports(replacement):
        raise TransferError("effective backend publication removal failed")
    deploy = backend.get("deploy", {})
    if (backend.get("network_mode") or replacement.get("network_mode") or backend.get("profiles")
            or backend.get("scale", 1) != 1 or not isinstance(deploy, dict) or deploy.get("replicas", 1) != 1):
        raise TransferError("ambiguous backend activation or network mode")
    original_network = backend.get("networks")
    if (not isinstance(original_network, dict) or set(original_network) != {spec["network"]}
            or original_network[spec["network"]] not in (None, {})):
        raise TransferError("existing backend network attachment unsupported")
    expected_network = {spec["network"]: {"ipv4_address": allocation["static_address"]}}
    if replacement.get("networks") != expected_network:
        raise TransferError("effective static backend address mismatch")
    healthcheck = backend.get("healthcheck")
    if (not isinstance(healthcheck, dict) or healthcheck.get("disable") or
            not isinstance(healthcheck.get("test"), list) or len(healthcheck["test"]) < 2
            or healthcheck["test"][0] not in ("CMD", "CMD-SHELL")):
        raise TransferError("existing backend healthcheck required")
    related = {name for name, service in pre.items() if name != spec["backend"]
               and (spec["network"] in (service.get("networks") or {})
                    or spec["backend"] in (service.get("depends_on") or {}))}
    if related != set(spec["workers"]):
        raise TransferError("worker or dependency inventory mismatch")
    _check_bridge(before, spec, allocation, scaffold.bridge_name)
    _check_bridge(after, spec, allocation, scaffold.bridge_name)
    normalized = deepcopy(after)
    proxy = normalized["services"].pop(spec["proxy"])
    if proxy.pop("network_mode", None) != "host" or proxy.get("networks") or proxy.get("ports"):
        raise TransferError("host-network core must not publish or attach bridge networks")
    # Reuse the exact generated-core policy checker with the host mode
    # separately verified above. This artificial network is never emitted.
    proxy["networks"] = {spec["network"]: None}
    expected = deepcopy(scaffold.definition)
    expected.pop("network_mode")
    expected["networks"] = [spec["network"]]
    _normalized_proxy(proxy, expected, spec)
    for name, service in post.items():
        if name in (spec["backend"], spec["proxy"]):
            continue
        if any(port.get("protocol", "tcp") == "tcp" and _published(port) == scaffold.binding[1]
               for port in _ports(service)):
            raise TransferError("potential conflicting host publication")
    restored = normalized["services"][spec["backend"]]
    restored["networks"] = original_network
    restored["ports"] = backend["ports"]
    if normalized != before:
        raise TransferError("unrelated effective configuration changed")
    return {**scaffold.redacted_summary, "status": "effective-model-validated"}
