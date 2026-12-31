"""Constrained offline source port transfer and effective Compose verification."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import ipaddress
import re

LIMIT = 256 * 1024
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
HEADER = re.compile(r"  ([A-Za-z0-9][A-Za-z0-9_.-]{0,127}):(?:[ ]+&[A-Za-z0-9_.-]+)?[ ]*(?:#.*)?\n?")
PROPERTY = re.compile(r"    ([A-Za-z0-9_.-]+|<<):")
SERVICES = re.compile(r"services:[ ]*(?:#.*)?\n?")
PORT_BLOCK = re.compile(r"    ports:[ ]*(?:#.*)?\n?")
PORT_LINE = re.compile(r"      - (?P<quote>['\"])(?P<mapping>[^'\"\n]+)(?P=quote)(?:[ ]*(?:#.*)?)?\n?")
MAPPING = re.compile(r"(?P<ip>\[[0-9A-Fa-f:]+\]|[0-9.]+):(?P<host>[0-9]{1,5}):(?P<target>[0-9]{1,5})(?P<protocol>/tcp)?")


class TransferError(ValueError):
    """Fixed diagnostic only: no source lines or effective values."""


@dataclass(frozen=True)
class PortTransfer:
    candidate: str
    backend: str
    proxy: str
    backend_port: int
    proxy_port: int
    bindings: tuple[tuple[str, int], ...]

    @property
    def redacted_summary(self):
        return {"status": "candidate-unvalidated", "backend_bindings_removed": len(self.bindings),
                "proxy_bindings_added": len(self.bindings), "unrelated_edits": 0}


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise TransferError("invalid port")
    return value


def _name(value):
    if not isinstance(value, str) or not SERVICE.fullmatch(value):
        raise TransferError("invalid service name")
    return value


def _address(value):
    if not isinstance(value, str) or "%" in value:
        raise TransferError("literal specific host IP required")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise TransferError("literal specific host IP required") from None
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or getattr(ip, "ipv4_mapped", None) is not None:
        raise TransferError("ambiguous host IP")
    return str(ip)


def _binding(mapping, target):
    match = MAPPING.fullmatch(mapping)
    if not match:
        raise TransferError("unsupported published-port syntax")
    address = _address(match.group("ip").strip("[]"))
    published = _port(int(match.group("host")))
    if _port(int(match.group("target"))) != target:
        raise TransferError("unexpected backend target port")
    return (address, published), match


def _spans(lines):
    starts = [i for i, line in enumerate(lines) if SERVICES.fullmatch(line)]
    if len(starts) != 1:
        raise TransferError("single block services mapping required")
    start = starts[0]
    end = len(lines)
    headers = []
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            end = index
            break
        if line.startswith("  ") and not line.startswith("   "):
            match = HEADER.fullmatch(line)
            if not match:
                raise TransferError("unsupported service declaration")
            headers.append((match.group(1), index))
        elif not line.startswith("    "):
            raise TransferError("unsupported service indentation")
    if len({name for name, _ in headers}) != len(headers):
        raise TransferError("duplicate service declaration")
    return {name: (index, headers[pos + 1][1] if pos + 1 < len(headers) else end)
            for pos, (name, index) in enumerate(headers)}


def _properties(lines, span):
    start, end = span
    if "&" in lines[start].split("#", 1)[0]:
        raise TransferError("anchored target service unsupported")
    found = {}
    for index in range(start + 1, end):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("    ") and not line.startswith("     "):
            match = PROPERTY.match(line)
            if not match or match.group(1) in found:
                raise TransferError("unsupported or duplicate target property")
            found[match.group(1)] = index
    return found


def generate(source, backend, proxy, backend_port, proxy_port):
    """Return a candidate, not an apply-ready configuration. No parsing/execution of env files."""
    backend, proxy = _name(backend), _name(proxy)
    backend_port, proxy_port = _port(backend_port), _port(proxy_port)
    if backend == proxy:
        raise TransferError("backend and proxy must differ")
    if (not isinstance(source, str) or len(source.encode()) > LIMIT or "\t" in source
            or "\r" in source or not source.endswith("\n")):
        raise TransferError("unsupported source encoding or size")
    lines = source.splitlines(keepends=True)
    if any(line.startswith(("---", "...", "%")) for line in lines):
        raise TransferError("multi-document or directive syntax unsupported")
    spans = _spans(lines)
    if backend not in spans or proxy not in spans:
        raise TransferError("target service missing")
    properties = _properties(lines, spans[backend])
    proxy_properties = _properties(lines, spans[proxy])
    if "ports" not in properties or "ports" in proxy_properties:
        raise TransferError("explicit backend ports and no proxy ports required")
    begin = properties["ports"]
    if not PORT_BLOCK.fullmatch(lines[begin]):
        raise TransferError("unsupported backend port block")
    candidate_block = [lines[begin]]
    bindings = []
    end = begin + 1
    while end < spans[backend][1]:
        line = lines[end]
        if line.startswith("      #"):
            candidate_block.append(line)
            end += 1
            continue
        match = PORT_LINE.fullmatch(line)
        if not match:
            break
        binding, parsed = _binding(match.group("mapping"), backend_port)
        if binding[1] in {port for _, port in bindings}:
            raise TransferError("ambiguous duplicate published port")
        bindings.append(binding)
        mapping = match.group("mapping")
        replacement = mapping[:parsed.start("target")] + str(proxy_port) + mapping[parsed.end("target"):]
        candidate_block.append(line[:match.start("mapping")] + replacement + line[match.end("mapping"):])
        end += 1
    if not bindings:
        raise TransferError("empty or unsupported backend port block")
    # No unrecognized nested content may remain under the removed property.
    for line in lines[end:spans[backend][1]]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("     "):
            raise TransferError("unsupported nested backend port content")
        break
    insert = spans[proxy][0] + 1
    result = []
    for index, line in enumerate(lines):
        if index == insert:
            result.extend(candidate_block)
        if not begin <= index < end:
            result.append(line)
    if insert == len(lines):
        result.extend(candidate_block)
    return PortTransfer("".join(result), backend, proxy, backend_port, proxy_port, tuple(bindings))


def _services(config):
    if not isinstance(config, dict) or not isinstance(config.get("services"), dict):
        raise TransferError("invalid effective Compose model")
    services = config["services"]
    if any(not isinstance(value, dict) for value in services.values()):
        raise TransferError("invalid effective service")
    return services


def _ports(service):
    ports = service.get("ports", [])
    if not isinstance(ports, list) or any(not isinstance(port, dict) for port in ports):
        raise TransferError("invalid normalized ports")
    return ports


def _published(port):
    value = port.get("published")
    if not isinstance(value, (str, int)) or isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,5}", str(value)):
        raise TransferError("unresolved effective published port")
    return _port(int(value))


def _target_bindings(service, target):
    result = []
    for port in _ports(service):
        if set(port) - {"host_ip", "published", "target", "protocol", "mode"}:
            raise TransferError("unsupported normalized binding metadata")
        if port.get("protocol", "tcp") != "tcp" or port.get("mode", "ingress") != "ingress":
            raise TransferError("unsupported normalized binding protocol or mode")
        if _port(port.get("target")) != target:
            raise TransferError("unexpected effective target")
        result.append((_address(port.get("host_ip")), _published(port)))
    if len(set(result)) != len(result):
        raise TransferError("duplicate effective binding")
    return sorted(result)


def _bridge_network(config, backend, proxy):
    if backend.get("network_mode") or proxy.get("network_mode"):
        raise TransferError("explicit network mode unsupported")
    a, b = backend.get("networks"), proxy.get("networks")
    all_networks = config.get("networks")
    if not isinstance(a, dict) or not isinstance(b, dict) or not isinstance(all_networks, dict):
        raise TransferError("explicit resolved networks required")
    for name in sorted(a.keys() & b.keys()):
        network = all_networks.get(name)
        if isinstance(network, dict) and network.get("driver", "bridge") == "bridge" and not network.get("external"):
            return
    raise TransferError("no shared resolved bridge network")


def _proxy_ready(plan, backend, proxy):
    for service in (backend, proxy):
        deploy = service.get("deploy", {})
        if (service.get("profiles") or service.get("scale", 1) != 1
                or not isinstance(deploy, dict) or deploy.get("replicas", 1) != 1):
            raise TransferError("profile or replica activation ambiguous")
    env, labels = proxy.get("environment"), proxy.get("labels")
    if not isinstance(env, dict) or not isinstance(labels, dict):
        raise TransferError("explicit Hotpot core config required")
    if (str(env.get("HOTPOT_PORT")) != str(plan.proxy_port)
            or env.get("HOTPOT_BIND") not in ("0.0.0.0", "::")
            or env.get("HOTPOT_UPSTREAM") not in (
                f"http://{plan.backend}:{plan.backend_port}",
                f"https://{plan.backend}:{plan.backend_port}")):
        raise TransferError("Hotpot proxy port or upstream mismatch")
    if (labels.get("io.hotpot.managed") != "true" or labels.get("io.hotpot.role") != "core"):
        raise TransferError("explicit Hotpot core identity required")
    _name(labels.get("io.hotpot.instance-id"))


def _without_ports(model, plan):
    normalized = deepcopy(model)
    services = normalized["services"]
    for service in (plan.backend, plan.proxy):
        services[service].pop("ports", None)
    return normalized


def validate_effective(plan, before, after):
    """Verify actual parsed models (all overlays included), never append an override blindly."""
    pre, post = _services(before), _services(after)
    if any(name not in config for config in (pre, post) for name in (plan.backend, plan.proxy)):
        raise TransferError("target service missing from model")
    expected = sorted(plan.bindings)
    if _target_bindings(pre[plan.backend], plan.backend_port) != expected or _ports(pre[plan.proxy]):
        raise TransferError("source and effective bindings differ")
    if _ports(post[plan.backend]) or _target_bindings(post[plan.proxy], plan.proxy_port) != expected:
        raise TransferError("effective backend removal or proxy publication failed")
    _bridge_network(after, post[plan.backend], post[plan.proxy])
    _proxy_ready(plan, post[plan.backend], post[plan.proxy])
    expected_ports = {port for _, port in expected}
    for name, service in post.items():
        if name in (plan.backend, plan.proxy):
            continue
        for port in _ports(service):
            if port.get("protocol", "tcp") == "tcp" and _published(port) in expected_ports:
                raise TransferError("potential conflicting effective publication")
    if _without_ports(before, plan) != _without_ports(after, plan):
        raise TransferError("unrelated effective configuration changed")
    return {**plan.redacted_summary, "status": "effective-model-validated"}
