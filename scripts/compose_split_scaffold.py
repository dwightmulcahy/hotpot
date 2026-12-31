"""Draft explicit split ingress for constrained, already resolved Compose source."""
from copy import deepcopy
from dataclasses import dataclass, field
import ipaddress
import json
import re

from .compose_port_transfer import (
    TransferError, LIMIT, _name, _port, _spans, _properties, _services,
    _target_bindings, _ports, _published, generate,
)
from .compose_scaffold import _spec, _definition, _lan, _mount, HOST_PATH
from hotpot_common.app_registry import parse_app_registry
from hotpot_common.ingress_binding import resolve_ingress_binding, validate_logical_configuration


_FIELDS = {"app", "mode", "public_ingress", "hostname", "zone_id", "tunnel_id",
           "backend_subnet", "lan_bind", "tunnel_network", "tunnel_subnet", "tunnel_scope",
           "trusted_bind", "relay_bind", "trusted", "relay"}
_TRUSTED = {"proxy", "instance_id", "collector_host_file", "policy_host_file", "data_host_dir"}
_RELAY = {"service", "image", "token_host_file"}
_PRIVATE = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_HOSTNAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_HEX_ID = re.compile(r"[a-f0-9]{32}")
_RELAY_IMAGE = re.compile(r"(?:docker\.io/)?cloudflare/cloudflared:([0-9]{4})\.([0-9]{1,2})\.([0-9]{1,3})@sha256:[a-f0-9]{64}")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


@dataclass(frozen=True)
class SplitDraft:
    candidate: str = field(repr=False)
    registry: str = field(repr=False)
    origin: dict = field(repr=False)
    spec: dict = field(repr=False)
    definitions: dict = field(repr=False)
    binding: tuple = field(repr=False)


def _network(value):
    try:
        network = ipaddress.ip_network(value, strict=True)
        if (not isinstance(value, str) or network.version != 4 or str(network) != value
                or not 16 <= network.prefixlen <= 28 or not any(network.subnet_of(x) for x in _PRIVATE)):
            raise ValueError()
        return network
    except (TypeError, ValueError):
        raise TransferError("explicit canonical private IPv4 bridge subnet required") from None


def _host(value, network):
    try:
        address = ipaddress.ip_address(value)
        if (not isinstance(value, str) or address.version != 4 or str(address) != value
                or address not in network or address in (network.network_address, network.broadcast_address)
                or address == network.network_address + 1):
            raise ValueError()
        return address
    except (TypeError, ValueError):
        raise TransferError("explicit usable static bridge address required") from None


def _split_spec(value):
    if not isinstance(value, dict) or set(value) != _FIELDS:
        raise TransferError("explicit split scaffold fields required")
    spec = deepcopy(value)
    app = _spec(spec["app"])
    if spec["mode"] not in ("mixed", "tunnel-only") or spec["public_ingress"] != "explicitly-approved":
        raise TransferError("explicit public ingress profile approval required")
    if spec["tunnel_scope"] != "dedicated-application-reviewed":
        raise TransferError("separate dedicated application tunnel required")
    if not isinstance(spec["hostname"], str) or not _HOSTNAME.fullmatch(spec["hostname"]):
        raise TransferError("exact public hostname required")
    if (not isinstance(spec["zone_id"], str) or not _HEX_ID.fullmatch(spec["zone_id"])
            or not isinstance(spec["tunnel_id"], str) or not _UUID.fullmatch(spec["tunnel_id"])):
        raise TransferError("exact Cloudflare zone and tunnel references required")
    if not isinstance(spec["trusted"], dict) or set(spec["trusted"]) != _TRUSTED:
        raise TransferError("explicit trusted-core settings required")
    trusted = _spec({**app, **spec["trusted"]})
    if not isinstance(spec["relay"], dict) or set(spec["relay"]) != _RELAY:
        raise TransferError("explicit relay settings required")
    relay = spec["relay"]
    names = {app["backend"], app["proxy"], trusted["proxy"], _name(relay["service"]), *app["workers"]}
    if len(names) != 4 + len(app["workers"]) or app["instance_id"] == trusted["instance_id"]:
        raise TransferError("distinct core, backend, worker and relay identities required")
    version = _RELAY_IMAGE.fullmatch(relay["image"]) if isinstance(relay["image"], str) else None
    if version is None or tuple(map(int, version.groups())) < (2025, 4, 0):
        raise TransferError("pinned token-file-capable Cloudflare relay image required")
    refs = [app[k] for k in ("registry_host_file", "collector_host_file", "policy_host_file", "data_host_dir")]
    refs += [trusted[k] for k in ("collector_host_file", "policy_host_file", "data_host_dir")] + [relay["token_host_file"]]
    from pathlib import PurePosixPath
    if any(not isinstance(x, str) or not HOST_PATH.fullmatch(x) or str(PurePosixPath(x)) != x
           or x.startswith("//") or ".." in PurePosixPath(x).parts for x in refs):
        raise TransferError("canonical private file references required")
    paths = [PurePosixPath(x) for x in refs]
    if len(set(paths)) != len(paths) or any(a in b.parents for a in paths for b in paths):
        raise TransferError("overlapping core or relay scope references")
    backend, tunnel = _network(spec["backend_subnet"]), _network(spec["tunnel_subnet"])
    if backend.overlaps(tunnel) or _name(spec["tunnel_network"]) == app["network"]:
        raise TransferError("dedicated non-overlapping tunnel frontend required")
    if spec["mode"] == "mixed":
        _host(spec["lan_bind"], backend)
    elif spec["lan_bind"] is not None:
        raise TransferError("tunnel-only cannot retain LAN bind")
    if _host(spec["trusted_bind"], tunnel) == _host(spec["relay_bind"], tunnel):
        raise TransferError("trusted peer and core addresses must differ")
    return spec, app, trusted


def _core(spec, app, *, trusted):
    value = _definition(app)
    address = spec["trusted_bind"] if trusted else spec["lan_bind"]
    env = value["environment"]
    env.update(HOTPOT_ENABLE_SPLIT_INGRESS="1", HOTPOT_BIND=address)
    value["networks"] = {app["network"]: {}}
    if trusted:
        env.update(HOTPOT_CLIENT_IP_MODE="cloudflare",
                   HOTPOT_TRUSTED_PROXY_CIDRS=spec["relay_bind"] + "/32")
        value["networks"][spec["tunnel_network"]] = {"ipv4_address": address}
    else:
        value["networks"][app["network"]] = {"ipv4_address": address}
    value["healthcheck"]["test"][2] = (
        f"import urllib.request; urllib.request.urlopen('http://{address}:{app['proxy_port']}/_hotpot/live', timeout=3).read()")
    return value


def _relay(spec):
    relay = spec["relay"]
    return {"image": relay["image"], "user": "65532:65532", "restart": "unless-stopped",
            "command": ["tunnel", "--no-autoupdate", "run", "--token-file", "/run/secrets/tunnel-token"],
            "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
            "volumes": [_mount(relay["token_host_file"], "/run/secrets/tunnel-token", True)],
            "networks": {spec["tunnel_network"]: {"ipv4_address": spec["relay_bind"]}}}


def _registry(spec, app, trusted, binding):
    q = json.dumps
    mixed = spec["mode"] == "mixed"
    primary = app if mixed else trusted
    def creds(core):
        root = "/run/secrets/" + core["instance_id"]
        return root + "/collector_token", root + "/policy_token"
    def url(address, port):
        return f"http://{address}:{port}"
    primary_addr = spec["lan_bind"] if mixed else spec["trusted_bind"]
    c, p = creds(primary)
    lines = ["schema_version = 2", "[[apps]]", f"id = {q(primary['instance_id'])}",
             f"name = {q(app['display_name'])}", f"profiles = {q(app['profiles'])}",
             "[apps.dashboard]", f"url = {q(url(primary_addr, primary['proxy_port']))}",
             "[apps.credentials]", f"collector_token_file = {q(c)}", f"policy_token_file = {q(p)}",
             "[apps.cloudflare]", f"zone_id = {q(spec['zone_id'])}", f"hosts = {q([spec['hostname']])}",
             "[apps.deployment]", f"service = {q(primary['proxy'])}",
             "[apps.deployment.desired]", f"project = {q(app['project'])}",
             f"backend_service = {q(app['backend'])}", f"backend_protocol = {q(app['backend_protocol'])}",
             f"backend_port = {app['backend_port']}", f"network = {q(app['network'])}",
             f"workers = {q(app['workers'])}", f"health_path = {q(app['health_path'])}",
             f"tunnel_id = {q(spec['tunnel_id'])}"]
    if not mixed:
        lines.append("public_only = true")
    if mixed:
        lines.extend(["[[apps.deployment.desired.listeners]]", f"address = {q(binding[0])}",
                      f"port = {binding[1]}", 'ingress = "lan"', f"cidrs = {q(_lan(app, binding))}"])
    lines.extend(["[[apps.deployment.desired.listeners]]", f"address = {q(spec['trusted_bind'])}",
                  f"port = {trusted['proxy_port']}", 'ingress = "trusted-proxy"',
                  'scope = "private-network"', f"network = {q(spec['tunnel_network'])}",
                  f"trusted_peer = {q(spec['relay_bind'] + '/32')}"])
    cores = [(trusted, spec["trusted_bind"], trusted["proxy_port"], spec["trusted_bind"], spec["tunnel_network"])]
    if mixed:
        cores.insert(0, (app, binding[0], binding[1], spec["lan_bind"], app["network"]))
    for core, listener, port, bind, network in cores:
        c, p = creds(core)
        lines.extend(["[[apps.deployment.desired.ingress_cores]]", f"id = {q(core['instance_id'])}",
                      f"service = {q(core['proxy'])}", f"dashboard_url = {q(url(bind, core['proxy_port']))}",
                      f"collector_token_file = {q(c)}", f"policy_token_file = {q(p)}",
                      f"listener_address = {q(listener)}", f"listener_port = {port}",
                      'network_mode = "bridge"', f"bind_address = {q(bind)}",
                      f"bind_port = {core['proxy_port']}", f"bind_network = {q(network)}"])
    return "\n".join(lines) + "\n"


def _frontend(spec):
    return {"driver": "bridge", "ipam": {"config": [{"subnet": spec["tunnel_subnet"]}]}}


def generate_split(source, specification):
    spec, app, trusted = _split_spec(specification)
    if (not isinstance(source, str) or len(source.encode()) > LIMIT or not source.endswith("\n")
            or "\r" in source or "\t" in source):
        raise TransferError("invalid source")
    definitions = {trusted["proxy"]: _core(spec, trusted, trusted=True),
                   spec["relay"]["service"]: _relay(spec)}
    mixed = spec["mode"] == "mixed"
    if mixed:
        definitions[app["proxy"]] = _core(spec, app, trusted=False)
    lines = source.splitlines(keepends=True)
    spans = _spans(lines)
    if set(definitions) & set(spans) or app["backend"] not in spans:
        raise TransferError("new core/relay services and existing backend required")
    insert = max(end for _, end in spans.values())
    added = []
    for name, definition in definitions.items():
        added.append(f"  {name}:\n")
        added.extend(f"    {key}: {json.dumps(value, ensure_ascii=True)}\n" for key, value in definition.items())
    staged = "".join(lines[:insert] + added + lines[insert:])
    # Transfer source port text to the primary, then remove it entirely for
    # explicit tunnel-only. The final effective model is independently checked.
    primary = app if mixed else trusted
    transfer = generate(staged, app["backend"], primary["proxy"], app["backend_port"], primary["proxy_port"])
    if len(transfer.bindings) != 1:
        raise TransferError("one explicit existing LAN bookmark required")
    binding = transfer.bindings[0]
    _lan(app, binding)
    lines = transfer.candidate.splitlines(keepends=True)
    if not mixed:
        span = _spans(lines)[primary["proxy"]]
        props = _properties(lines, span)
        pos = props["ports"]
        end = min((x for x in props.values() if x > pos), default=span[1])
        del lines[pos:end]
    headers = [i for i, line in enumerate(lines) if re.fullmatch(r"networks: *(?:#.*)?\n", line)]
    if len(headers) != 1:
        raise TransferError("one explicit top-level networks block required")
    lines.insert(headers[0] + 1, f"  {spec['tunnel_network']}: {json.dumps(_frontend(spec))}\n")
    origin = {"hostname": spec["hostname"], "tunnel_id": spec["tunnel_id"],
              "zone_id": spec["zone_id"], "origin": f"http://{spec['trusted_bind']}:{trusted['proxy_port']}",
              "status": "draft-no-provider-or-host-evidence"}
    return SplitDraft("".join(lines), _registry(spec, app, trusted, binding), origin, spec, definitions, binding)

def _normal_service(value, expected):
    actual = deepcopy(value)
    for key in ("command", "entrypoint"):
        if actual.get(key) is None and key not in expected:
            actual.pop(key, None)
    for volume in actual.get("volumes", []):
        volume.setdefault("read_only", False)
    for dependency in actual.get("depends_on", {}).values():
        if dependency.pop("required", True) is not True or dependency.pop("restart", False) is not False:
            raise TransferError("altered generated health gate")
    actual["networks"] = {k: v or {} for k, v in actual.get("networks", {}).items()}
    if actual != expected:
        raise TransferError("generated service policy mismatch")


def _network_config(model, name, expected, *, lan_address=None):
    value = model.get("networks", {}).get(name)
    if (not isinstance(value, dict) or value.get("driver") != "bridge" or value.get("external")
            or value.get("enable_ipv6") or value.get("driver_opts")):
        raise TransferError("explicit normal IPv4 bridge required")
    ipam = value.get("ipam")
    configs = ipam.get("config") if isinstance(ipam, dict) else None
    if not isinstance(ipam, dict) or ipam.get("driver", "default") != "default" or not isinstance(configs, list) or len(configs) != 1 or not isinstance(configs[0], dict):
        raise TransferError("explicit single-subnet bridge IPAM required")
    item = configs[0]
    if item.get("subnet") != expected or set(item) - {"subnet", "ip_range", "gateway"}:
        raise TransferError("bridge IPAM differs from reviewed subnet")
    network = _network(expected)
    gateway = item.get("gateway", str(network.network_address + 1))
    if gateway != str(network.network_address + 1):
        raise TransferError("only conventional explicit gateway supported")
    if lan_address is not None:
        dynamic = _network(item.get("ip_range"))
        if not dynamic.subnet_of(network) or ipaddress.ip_address(lan_address) in dynamic:
            raise TransferError("static LAN address must be outside dynamic bridge allocation")
    return value


def validate_split(plan, before, after):
    spec, app, trusted = _split_spec(plan.spec)
    mixed = spec["mode"] == "mixed"
    expected = {trusted["proxy"]: _core(spec, trusted, trusted=True),
                spec["relay"]["service"]: _relay(spec)}
    if mixed:
        expected[app["proxy"]] = _core(spec, app, trusted=False)
    origin = {"hostname": spec["hostname"], "tunnel_id": spec["tunnel_id"],
              "zone_id": spec["zone_id"], "origin": f"http://{spec['trusted_bind']}:{trusted['proxy_port']}",
              "status": "draft-no-provider-or-host-evidence"}
    if (plan.definitions != expected or plan.origin != origin
            or plan.registry != _registry(spec, app, trusted, plan.binding)):
        raise TransferError("split draft modified")
    old, new = _services(before), _services(after)
    if (before.get("name") != app["project"] or after.get("name") != app["project"]
            or set(expected) & set(old) or set(new) != set(old) | set(expected)
            or app["backend"] not in old):
        raise TransferError("split service or project mismatch")
    backend = old[app["backend"]]
    if (_target_bindings(backend, app["backend_port"]) != [plan.binding]
            or _ports(new[app["backend"]]) or backend.get("network_mode")
            or backend.get("profiles") or backend.get("scale", 1) != 1
            or backend.get("deploy", {}).get("replicas", 1) != 1
            or set(backend.get("networks", {})) != {app["network"]}):
        raise TransferError("backend publication or network mismatch")
    check = backend.get("healthcheck", {})
    if check.get("disable") or not isinstance(check.get("test"), list) or len(check["test"]) < 2 or check["test"][0] not in ("CMD", "CMD-SHELL"):
        raise TransferError("existing backend health gate required")
    cidrs = _lan(app, plan.binding)
    base = _network_config(before, app["network"], spec["backend_subnet"], lan_address=spec["lan_bind"])
    if mixed and base.get("internal"):
        raise TransferError("standard LAN publication requires non-internal backend bridge")
    before_networks = before.get("networks", {})
    if spec["tunnel_network"] in before_networks:
        raise TransferError("existing trusted frontend cannot be reused")
    frontend = _network_config(after, spec["tunnel_network"], spec["tunnel_subnet"])
    if set(frontend) - {"name", "driver", "ipam", "enable_ipv6"} or set(frontend["ipam"]) - {"driver", "config"} or frontend["ipam"]["config"] != _frontend(spec)["ipam"]["config"]:
        raise TransferError("unexpected trusted frontend configuration")
    new_subnet = _network(spec["tunnel_subnet"])
    base_subnet = _network(spec["backend_subnet"])
    if any(ipaddress.ip_network(cidr).overlaps(network) for cidr in cidrs
           for network in (base_subnet, new_subnet)):
        raise TransferError("approved LAN network overlaps generated bridge")
    for name, row in before_networks.items():
        if name != app["network"]:
            try:
                subnet = _network(row["ipam"]["config"][0]["subnet"])
                _network_config(before, name, str(subnet))
                if subnet.overlaps(new_subnet) or subnet.overlaps(base_subnet):
                    raise TransferError("bridge subnet collision")
            except (KeyError, TypeError, IndexError):
                raise TransferError("unresolved bridge inventory") from None
    related = set()
    for name, service in old.items():
        networks = service.get("networks") or {}
        if service.get("network_mode") or service.get("links") or service.get("external_links"):
            raise TransferError("alternate service network path")
        if name != app["backend"] and (app["network"] in networks or app["backend"] in (service.get("depends_on") or {})):
            related.add(name)
        if app["network"] in networks:
            if service.get("network_mode") or set(networks) != {app["network"]}:
                raise TransferError("alternate backend attachment")
            attachment = networks[app["network"]] or {}
            if mixed and attachment.get("ipv4_address") == spec["lan_bind"]:
                raise TransferError("static LAN address collision")
        if name != app["backend"]:
            for port in _ports(service):
                if port.get("protocol", "tcp") == "tcp" and _published(port) == plan.binding[1]:
                    raise TransferError("existing host bookmark collision")
    if related != set(app["workers"]) or any(_ports(old[name]) for name in related):
        raise TransferError("worker inventory mismatch")
    normalized = deepcopy(after)
    normalized["networks"].pop(spec["tunnel_network"])
    for name, definition in expected.items():
        service = normalized["services"].pop(name)
        if mixed and name == app["proxy"]:
            if _target_bindings(service, app["proxy_port"]) != [plan.binding]:
                raise TransferError("LAN bookmark not preserved")
            service.pop("ports")
        elif _ports(service):
            raise TransferError("trusted core or relay cannot publish host ports")
        _normal_service(service, definition)
    old_copy = deepcopy(before)
    old_copy["services"][app["backend"]].pop("ports")
    normalized["services"][app["backend"]].pop("ports", None)
    if normalized != old_copy:
        raise TransferError("unrelated effective model changed")
    try:
        registry = parse_app_registry(plan.registry)
        for core in (app, trusted) if mixed else (trusted,):
            binding = resolve_ingress_binding(registry, core["instance_id"])
            env = expected[core["proxy"]]["environment"]
            validate_logical_configuration(binding, bind=env["HOTPOT_BIND"], port=int(env["HOTPOT_PORT"]),
                                           upstream=env["HOTPOT_UPSTREAM"], client_ip_mode=env["HOTPOT_CLIENT_IP_MODE"],
                                           trusted_proxy_cidrs=tuple(filter(None, env["HOTPOT_TRUSTED_PROXY_CIDRS"].split(","))),
                                           credential_environment=env)
    except RuntimeError:
        raise TransferError("generated registry core binding mismatch") from None
    return {"status": "effective-model-validated-not-deployed", "mode": spec["mode"],
            "public_origin_draft": True, "lan_bookmark_preserved": mixed,
            "backend_publication_removed": True, "host_provider_acceptance_required": True}
