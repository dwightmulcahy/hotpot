from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit


_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


@dataclass(frozen=True)
class RegistryCloudflare:
    zone_id: str
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class RegistryCredentials:
    collector_token_file: str
    policy_token_file: str


@dataclass(frozen=True)
class RegistryListener:
    address: str
    port: int
    ingress: str
    cidrs: tuple[str, ...]
    scope: str = "host"
    network: str | None = None
    trusted_peer: str | None = None


@dataclass(frozen=True)
class RegistryIngressCore:
    """Separate core identity and credential scope, for planning only."""

    instance_id: str
    service: str
    dashboard_url: str
    credentials: RegistryCredentials
    listener_address: str
    listener_port: int
    network_mode: str | None = None
    bind_address: str | None = None
    bind_port: int | None = None
    bind_network: str | None = None


@dataclass(frozen=True)
class RegistryDeployment:
    """Desired metadata, never proof of actual network protection."""

    project: str
    backend_service: str
    backend_protocol: str
    backend_port: int
    network: str
    backend_address: str | None
    listeners: tuple[RegistryListener, ...]
    workers: tuple[str, ...]
    tunnel_id: str | None
    health_path: str
    ingress_cores: tuple[RegistryIngressCore, ...] = ()
    public_only: bool = False


@dataclass(frozen=True)
class RegistryApp:
    instance_id: str
    name: str
    url: str
    profiles: tuple[str, ...]
    service: str | None
    cloudflare: RegistryCloudflare | None
    credentials: RegistryCredentials | None
    desired: RegistryDeployment | None = None


@dataclass(frozen=True)
class AppRegistry:
    apps: tuple[RegistryApp, ...]
    source: str
    schema_version: int = 1

    def by_id(self) -> dict[str, RegistryApp]:
        return {app.instance_id: app for app in self.apps}


def _required_table(value: object, *, context: str) -> dict:
    if not isinstance(value, dict):
        raise RuntimeError(f"{context} must be a TOML table")
    return value


def _clean_id(value: object) -> str:
    instance_id = str(value or "").strip()
    if not instance_id:
        raise RuntimeError("Each app requires a non-empty id")
    if not _ID_RE.fullmatch(instance_id):
        raise RuntimeError(
            f"Invalid app id {instance_id!r}; use lowercase letters, digits, '.', '_' or '-'"
        )
    return instance_id


def _clean_url(value: object, *, instance_id: str) -> str:
    url = str(value or "").strip().rstrip("/")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError(
            f"App {instance_id!r} dashboard.url must be an absolute http(s) URL"
        )
    if parsed.username or parsed.password:
        raise RuntimeError(
            f"App {instance_id!r} dashboard.url must not contain credentials"
        )
    return url


def _clean_profiles(value: object, *, instance_id: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise RuntimeError(f"App {instance_id!r} profiles must be a TOML array")
    profiles: list[str] = []
    seen: set[str] = set()
    for item in value:
        profile = str(item or "").strip()
        if not profile:
            raise RuntimeError(f"App {instance_id!r} profiles may not contain blanks")
        if profile not in seen:
            profiles.append(profile)
            seen.add(profile)
    return tuple(profiles)


def _clean_service(value: object, *, instance_id: str) -> str | None:
    if value is None:
        return None
    service = str(value).strip()
    if not service:
        raise RuntimeError(
            f"App {instance_id!r} deployment.service must not be blank"
        )
    return service


def _clean_secret_path(value: object, *, instance_id: str, field: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise RuntimeError(f"App {instance_id!r} credentials.{field} is required")
    path = Path(raw)
    if not path.is_absolute():
        raise RuntimeError(
            f"App {instance_id!r} credentials.{field} must be an absolute path"
        )
    return str(path)


def _clean_hosts(value: object, *, instance_id: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise RuntimeError(
            f"App {instance_id!r} cloudflare.hosts must be a non-empty TOML array"
        )
    hosts: set[str] = set()
    for item in value:
        host = str(item or "").strip().lower().rstrip(".")
        if (
            not host
            or "://" in host
            or "/" in host
            or any(ch.isspace() for ch in host)
        ):
            raise RuntimeError(
                f"App {instance_id!r} has invalid Cloudflare hostname {item!r}"
            )
        hosts.add(host)
    return tuple(sorted(hosts))



_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _strict_table(value, allowed, context):
    raw = _required_table(value, context=context)
    if raw.keys() - allowed:
        # Never echo unexpected fields or values, which could include credentials.
        raise RuntimeError(f"{context} has unsupported fields")
    return raw


def _identifier(value):
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise RuntimeError("Desired deployment requires a safe identifier")
    return value


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise RuntimeError("Desired deployment requires a valid port")
    return value


def _literal_address(value):
    try:
        address = ip_address(value) if isinstance(value, str) else None
        if address is None or address.is_unspecified or address.is_multicast or address.is_link_local or getattr(address, "scope_id", None) or getattr(address, "ipv4_mapped", None):
            raise ValueError()
    except ValueError as exc:
        raise RuntimeError("Desired deployment requires a concrete unicast address") from exc
    return address


def _private_v4(address):
    return address.version == 4 and any(address in ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _listener(value):
    raw = _strict_table(value, {"address", "port", "ingress", "cidrs", "scope", "network", "trusted_peer"}, "Listener")
    address = _literal_address(raw.get("address"))
    ingress = raw.get("ingress")
    if ingress not in ("lan", "trusted-proxy"):
        raise RuntimeError("Listener requires lan or trusted-proxy ingress")
    cidrs = raw.get("cidrs", [])
    if not isinstance(cidrs, list):
        raise RuntimeError("Listener CIDRs must be an array")
    normalized = set()
    for cidr in cidrs:
        try:
            network = ip_network(cidr, strict=True) if isinstance(cidr, str) else None
            if network is None or network.version != address.version or network.prefixlen == 0 or network.is_multicast or network.is_loopback or network.is_link_local:
                raise ValueError()
        except ValueError as exc:
            raise RuntimeError("Listener CIDRs require scoped same-family networks") from exc
        normalized.add(str(network))
    if ingress == "lan" and (address.is_loopback or not normalized):
        raise RuntimeError("LAN listeners require a non-loopback address and explicit CIDRs")
    scope = raw.get("scope", "host")
    network = raw.get("network")
    trusted_peer = raw.get("trusted_peer")
    if scope == "private-network":
        if ingress != "trusted-proxy" or not _private_v4(address) or normalized:
            raise RuntimeError("Private ingress requires a dedicated IPv4 trusted-proxy listener")
        network = _identifier(network)
        try:
            peer = ip_network(trusted_peer, strict=True) if isinstance(trusted_peer, str) else None
            if peer is None or peer.version != 4 or peer.prefixlen != 32 or not _private_v4(peer.network_address) or peer.network_address == address:
                raise ValueError()
        except ValueError as exc:
            raise RuntimeError("Private ingress requires an exact distinct private IPv4 /32 peer") from exc
        trusted_peer = str(peer)
    elif scope == "host":
        if network is not None or trusted_peer is not None:
            raise RuntimeError("Host listener cannot define private network trust")
        if ingress == "trusted-proxy" and not address.is_loopback:
            raise RuntimeError("Trusted-proxy host listeners must bind loopback")
        if ingress == "trusted-proxy" and normalized:
            raise RuntimeError("Loopback proxy listeners cannot define LAN CIDRs")
    else:
        raise RuntimeError("Unsupported listener scope")
    return RegistryListener(str(address), _port(raw.get("port")), ingress, tuple(sorted(normalized)), scope, network, trusted_peer)


def _scoped_credentials(instance_id, raw):
    base = f"/run/secrets/{instance_id}/"
    refs = []
    for name in ("collector_token_file", "policy_token_file"):
        value = raw.get(name)
        if not isinstance(value, str) or not value.startswith(base) or not _NAME_RE.fullmatch(value[len(base):]):
            raise RuntimeError("Ingress core requires separate scoped credential-file references")
        refs.append(value)
    if refs[0] == refs[1]:
        raise RuntimeError("Ingress credential references must differ")
    return RegistryCredentials(*refs)


def _ingress_core(value):
    raw = _strict_table(value, {"id", "service", "dashboard_url", "collector_token_file",
                                "policy_token_file", "listener_address", "listener_port",
                                "network_mode", "bind_address", "bind_port", "bind_network"}, "Ingress core")
    instance_id = raw.get("id")
    if not isinstance(instance_id, str) or len(instance_id) > 128 or not _ID_RE.fullmatch(instance_id):
        raise RuntimeError("Invalid ingress core identity")
    url = raw.get("dashboard_url")
    if not isinstance(url, str) or any(ch.isspace() for ch in url):
        raise RuntimeError("Ingress dashboard URL is required")
    try:
        url = _clean_url(url, instance_id=instance_id)
        parsed = urlsplit(url)
        if parsed.query or parsed.fragment or parsed.path not in ("", "/") or parsed.port is None:
            raise ValueError()
    except ValueError as exc:
        raise RuntimeError("Ingress dashboard URL requires an explicit port and no query or fragment") from exc
    return RegistryIngressCore(instance_id, _identifier(raw.get("service")), url,
                               _scoped_credentials(instance_id, raw),
                               str(_literal_address(raw.get("listener_address"))),
                               _port(raw.get("listener_port")), raw.get("network_mode"),
                               raw.get("bind_address"), raw.get("bind_port"), raw.get("bind_network"))


def _core_bind(core, listener, backend_network):
    """Normalize actual bind separately from host publication, without guessing."""
    mode = core.network_mode
    address, port, network = core.bind_address, core.bind_port, core.bind_network
    if mode is None:
        if any(value is not None for value in (address, port, network)):
            raise RuntimeError("Explicit bind metadata requires network_mode")
        # Existing schema-2 records described only host or private trusted scope.
        mode = "bridge" if listener.scope == "private-network" else "host"
        address, port = listener.address, listener.port
        network = listener.network if mode == "bridge" else None
    if mode == "host":
        if listener.scope != "host" or network is not None:
            raise RuntimeError("Host-mode core requires exact host listener scope")
        address = listener.address if address is None else str(_literal_address(address))
        port = listener.port if port is None else _port(port)
        if (address, port) != (listener.address, listener.port):
            raise RuntimeError("Host-mode bind must equal the host listener")
    elif mode == "bridge":
        address = str(_literal_address(address))
        port = _port(port)
        network = _identifier(network)
        if listener.scope == "private-network":
            if listener.ingress != "trusted-proxy" or (address, port, network) != (
                    listener.address, listener.port, listener.network):
                raise RuntimeError("Trusted bridge bind must equal its private listener")
            if network == backend_network:
                raise RuntimeError("Trusted ingress network must be distinct from backend network")
        elif listener.scope == "host" and listener.ingress == "lan":
            if (network != backend_network or not _private_v4(ip_address(address)) or
                    address == listener.address):
                raise RuntimeError("LAN bridge requires a distinct private bind on the declared backend bridge")
        else:
            raise RuntimeError("Unsupported bridge listener scope")
    else:
        raise RuntimeError("Unsupported ingress core network mode")
    return mode, address, port, network


def _core_records(raw, listeners, backend_network, public_only):
    cores = raw.get("ingress_cores")
    if cores is None:
        if public_only:
            raise RuntimeError("Public-only ingress requires an explicit trusted core record")
        if any(listener.scope != "host" for listener in listeners):
            raise RuntimeError("Private ingress requires explicit separate core records")
        return ()
    expected = 1 if public_only else 2
    if not isinstance(cores, list) or len(cores) != expected or len(listeners) != expected:
        if public_only:
            raise RuntimeError("Public-only ingress requires exactly one trusted core and listener")
        raise RuntimeError("Mixed ingress requires exactly two separate core records and listeners")
    records = tuple(_ingress_core(item) for item in cores)
    endpoints = {(item.address, item.port): item for item in listeners}
    kinds = {"trusted-proxy"} if public_only else {"lan", "trusted-proxy"}
    if len(endpoints) != expected or {item.ingress for item in listeners} != kinds:
        if public_only:
            raise RuntimeError("Public-only ingress may not define a LAN listener")
        raise RuntimeError("Mixed ingress requires distinct LAN and trusted-proxy listeners")
    if {(core.listener_address, core.listener_port) for core in records} != endpoints.keys():
        raise RuntimeError("Ingress core listener references must be one-to-one")
    if any(len({getattr(core, field) for core in records}) != expected
           for field in ("instance_id", "service", "dashboard_url")):
        raise RuntimeError("Ingress cores require distinct identities, services and dashboard URLs")
    if any(item.network == backend_network for item in listeners if item.scope == "private-network"):
        raise RuntimeError("Trusted ingress network must be distinct from backend network")
    normalized = []
    for core in records:
        mode, address, port, network = _core_bind(core, endpoints[(core.listener_address, core.listener_port)], backend_network)
        normalized.append(replace(core, network_mode=mode, bind_address=address,
                                  bind_port=port, bind_network=network))
    return tuple(normalized)


def _desired(value):
    raw = _strict_table(value, {"project", "backend_service", "backend_protocol", "backend_port", "network", "backend_address", "listeners", "workers", "tunnel_id", "health_path", "ingress_cores", "public_only"}, "Desired deployment")
    project = _identifier(raw.get("project"))
    backend = _identifier(raw.get("backend_service"))
    network = _identifier(raw.get("network"))
    protocol = raw.get("backend_protocol")
    if protocol not in ("http", "https"):
        raise RuntimeError("Backend protocol must be http or https")
    address = raw.get("backend_address")
    if address is not None:
        parsed = _literal_address(address)
        if parsed.is_loopback:
            raise RuntimeError("Backend address cannot be loopback")
        address = str(parsed)
    listeners = raw.get("listeners")
    if not isinstance(listeners, list) or not listeners:
        raise RuntimeError("Desired deployment requires listeners")
    listeners = tuple(_listener(item) for item in listeners)
    workers = raw.get("workers", [])
    if not isinstance(workers, list):
        raise RuntimeError("Workers must be an array of service names")
    workers = tuple(_identifier(worker) for worker in workers)
    if len(set(workers)) != len(workers) or backend in workers:
        raise RuntimeError("Worker references must be unique and distinct from backend")
    tunnel_id = raw.get("tunnel_id")
    if tunnel_id is not None:
        tunnel_id = _identifier(tunnel_id)
    if bool(tunnel_id) != any(item.ingress == "trusted-proxy" for item in listeners):
        raise RuntimeError("Trusted-proxy ingress requires a tunnel reference")
    health_path = raw.get("health_path", "/")
    if not isinstance(health_path, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]*", health_path) or "//" in health_path or ".." in health_path.split("/"):
        raise RuntimeError("Health path must be an absolute safe path")
    public_only = raw.get("public_only", False)
    if type(public_only) is not bool:
        raise RuntimeError("public_only must be a boolean")
    return RegistryDeployment(project, backend, protocol, _port(raw.get("backend_port")), network, address, listeners, workers, tunnel_id, health_path, _core_records(raw, listeners, network, public_only), public_only)


def _check_ingress_scopes(apps):
    base_networks = {app.desired.network for app in apps if app.desired}
    backend_ips = {app.desired.backend_address for app in apps if app.desired and app.desired.backend_address}
    listener_ips = {listener.address for app in apps if app.desired for listener in app.desired.listeners}
    bridge_lan_ips = [core.bind_address for app in apps if app.desired
                      for core in app.desired.ingress_cores if core.network_mode == "bridge"
                      and (core.bind_address, core.bind_port) != (core.listener_address, core.listener_port)]
    if len(set(bridge_lan_ips)) != len(bridge_lan_ips) or set(bridge_lan_ips) & (backend_ips | listener_ips):
        raise RuntimeError("LAN bridge bind address conflicts with another endpoint")
    all_bind_ips = {core.bind_address for app in apps if app.desired for core in app.desired.ingress_cores}
    networks = set()
    peers = set()
    extra_ids, extra_services, extra_urls, extra_refs = set(), set(), set(), set()
    for app in apps:
        desired = app.desired
        if desired is None or not desired.ingress_cores:
            continue
        kind_by_endpoint = {(item.address, item.port): item.ingress for item in desired.listeners}
        by_kind = {kind_by_endpoint[(core.listener_address, core.listener_port)]: core
                   for core in desired.ingress_cores}
        primary = by_kind["trusted-proxy"] if desired.public_only else by_kind["lan"]
        trusted = None if desired.public_only else by_kind["trusted-proxy"]
        if (primary.instance_id, primary.service, primary.dashboard_url, primary.credentials) != (
                app.instance_id, app.service, app.url, app.credentials):
            if desired.public_only:
                raise RuntimeError("Public-only core must match the existing primary app identity and credentials")
            raise RuntimeError("LAN core must match the existing primary app identity and credentials")
        other_apps = [other for other in apps if other is not app]
        base_ids = {other.instance_id for other in apps}
        base_services = {other.service for other in apps if other.service}
        base_urls = {other.url for other in apps}
        other_refs = {ref for other in other_apps if other.credentials
                      for ref in (other.credentials.collector_token_file, other.credentials.policy_token_file)}
        own_refs = {primary.credentials.collector_token_file, primary.credentials.policy_token_file}
        if (primary.service in {other.service for other in other_apps} or
                primary.dashboard_url in {other.url for other in other_apps} or own_refs & other_refs):
            raise RuntimeError("Primary ingress core conflicts with another app scope")
        if trusted is not None:
            trusted_refs = {trusted.credentials.collector_token_file, trusted.credentials.policy_token_file}
            if (trusted.instance_id in base_ids or trusted.instance_id in extra_ids or
                    trusted.service in base_services or trusted.service in extra_services or
                    trusted.dashboard_url in base_urls or trusted.dashboard_url in extra_urls or
                    trusted_refs & (other_refs | own_refs | extra_refs)):
                raise RuntimeError("Trusted ingress core conflicts with another app scope")
            if trusted.service in (desired.backend_service, *desired.workers):
                raise RuntimeError("Trusted ingress core cannot be backend or worker")
            extra_ids.add(trusted.instance_id)
            extra_services.add(trusted.service)
            extra_urls.add(trusted.dashboard_url)
            extra_refs.update(trusted_refs)
        for listener in desired.listeners:
            if listener.scope != "private-network":
                continue
            peer_address = listener.trusted_peer.split("/")[0]
            if (listener.network in base_networks or listener.network in networks or
                    peer_address in backend_ips or peer_address in listener_ips or peer_address in all_bind_ips or peer_address in peers):
                raise RuntimeError("Dedicated trusted ingress network or peer conflict")
            networks.add(listener.network)
            peers.add(peer_address)


def _check_desired(apps):
    services = set()
    listeners = set()
    addresses = set()
    public_hosts = set()
    backend_ips = set()
    for app in apps:
        if app.cloudflare:
            hosts = set(app.cloudflare.hosts)
            if public_hosts & hosts:
                raise RuntimeError("Cloudflare hostnames must be unique")
            public_hosts |= hosts
        desired = app.desired
        if desired is None:
            continue
        if app.service is None:
            raise RuntimeError("Desired deployment requires a Hotpot deployment.service reference")
        if desired.backend_service == app.service or app.service in desired.workers:
            raise RuntimeError("Hotpot service cannot also be a backend or worker")
        if desired.tunnel_id and app.cloudflare is None:
            raise RuntimeError("Tunnel reference requires a Cloudflare target")
        project_services = {(desired.project, name) for name in (desired.backend_service, *desired.workers)}
        if services & project_services:
            raise RuntimeError("Desired deployment service references conflict")
        services |= project_services
        if desired.backend_address:
            key = desired.project, desired.network, desired.backend_address
            if key in addresses:
                raise RuntimeError("Desired backend address conflict")
            addresses.add(key)
            backend_ips.add(desired.backend_address)
        for listener in desired.listeners:
            key = listener.address, listener.port
            if key in listeners:
                raise RuntimeError("Desired listener conflict")
            listeners.add(key)
    if backend_ips & {address for address, _ in listeners}:
        raise RuntimeError("Backend and listener addresses must not overlap")
    _check_ingress_scopes(apps)


def _parse_app(value: object, *, schema_version: int = 1) -> RegistryApp:
    raw = _required_table(value, context="Each apps entry")
    instance_id = _clean_id(raw.get("id"))
    name = str(raw.get("name") or instance_id).strip()
    if not name:
        raise RuntimeError(f"App {instance_id!r} name must not be blank")

    dashboard = _required_table(
        raw.get("dashboard"), context=f"App {instance_id!r} dashboard"
    )
    url = _clean_url(dashboard.get("url"), instance_id=instance_id)
    profiles = _clean_profiles(raw.get("profiles"), instance_id=instance_id)

    deployment_raw = raw.get("deployment")
    service = None
    desired = None
    if deployment_raw is not None:
        deployment = _required_table(
            deployment_raw, context=f"App {instance_id!r} deployment"
        )
        service = _clean_service(
            deployment.get("service"), instance_id=instance_id
        )
        if "desired" in deployment:
            if schema_version != 2:
                raise RuntimeError("Desired deployment metadata requires schema_version = 2")
            desired = _desired(deployment["desired"])
            if service is not None:
                _identifier(service)

    cloudflare_raw = raw.get("cloudflare")
    cloudflare = None
    if cloudflare_raw is not None:
        cloudflare_table = _required_table(
            cloudflare_raw, context=f"App {instance_id!r} cloudflare"
        )
        zone_id = str(cloudflare_table.get("zone_id") or "").strip()
        if not zone_id:
            raise RuntimeError(
                f"App {instance_id!r} cloudflare.zone_id is required"
            )
        hosts = _clean_hosts(
            cloudflare_table.get("hosts"), instance_id=instance_id
        )
        cloudflare = RegistryCloudflare(zone_id=zone_id, hosts=hosts)

    credentials_raw = raw.get("credentials")
    credentials = None
    if credentials_raw is not None:
        credentials_table = _required_table(
            credentials_raw, context=f"App {instance_id!r} credentials"
        )
        collector_token_file = _clean_secret_path(
            credentials_table.get("collector_token_file"),
            instance_id=instance_id,
            field="collector_token_file",
        )
        policy_token_file = _clean_secret_path(
            credentials_table.get("policy_token_file"),
            instance_id=instance_id,
            field="policy_token_file",
        )
        if collector_token_file == policy_token_file:
            raise RuntimeError(
                f"App {instance_id!r} collector and policy token files must differ"
            )
        credentials = RegistryCredentials(
            collector_token_file=collector_token_file,
            policy_token_file=policy_token_file,
        )

    return RegistryApp(
        instance_id=instance_id,
        name=name,
        url=url,
        profiles=profiles,
        service=service,
        cloudflare=cloudflare,
        credentials=credentials,
        desired=desired,
    )


def parse_app_registry(raw: bytes | str, *, source: str = "<memory>") -> AppRegistry:
    try:
        payload = tomllib.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RuntimeError(f"App registry {source} is not valid TOML: {exc}") from exc

    schema_version = payload.get("schema_version", 1)
    if type(schema_version) is not int or schema_version not in (1, 2):
        raise RuntimeError("Unsupported app registry schema version")
    apps_raw = payload.get("apps")
    if not isinstance(apps_raw, list) or not apps_raw:
        raise RuntimeError("App registry requires at least one [[apps]] entry")

    apps: list[RegistryApp] = []
    seen: set[str] = set()
    for value in apps_raw:
        app = _parse_app(value, schema_version=schema_version)
        if app.instance_id in seen:
            raise RuntimeError(f"Duplicate app id: {app.instance_id}")
        seen.add(app.instance_id)
        apps.append(app)

    if schema_version == 2:
        _check_desired(apps)
    return AppRegistry(apps=tuple(apps), source=source, schema_version=schema_version)


def load_app_registry(path: str | Path | None = None) -> AppRegistry:
    selected = (
        Path(path)
        if path is not None
        else Path(os.getenv("HOTPOT_APP_REGISTRY", "/config/apps.toml"))
    )
    try:
        raw = selected.read_bytes()
    except OSError as exc:
        raise RuntimeError(f"Could not read app registry {selected}: {exc}") from exc
    registry = parse_app_registry(raw, source=str(selected))
    if any(app.desired and app.desired.ingress_cores for app in registry.apps):
        raise RuntimeError("Separate ingress core metadata is planning-only; runtime consumer support required")
    return registry


def _legacy_cloudflare(raw: str) -> dict[str, RegistryCloudflare]:
    raw = raw.strip()
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("HOTPOT_CLOUDFLARE_TARGETS must be valid JSON") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("HOTPOT_CLOUDFLARE_TARGETS must be a JSON object")
    result: dict[str, RegistryCloudflare] = {}
    for instance_id, value in payload.items():
        key = _clean_id(instance_id)
        table = _required_table(
            value, context=f"Cloudflare target {key!r}"
        )
        zone_id = str(table.get("zone_id") or "").strip()
        if not zone_id:
            raise RuntimeError(f"Cloudflare target {key!r} requires zone_id")
        result[key] = RegistryCloudflare(
            zone_id=zone_id,
            hosts=_clean_hosts(table.get("hosts"), instance_id=key),
        )
    return result


def registry_from_environment() -> AppRegistry:
    """Load the registry, with legacy dashboard env as a migration fallback."""

    configured = os.getenv("HOTPOT_APP_REGISTRY", "").strip()
    if configured:
        return load_app_registry(configured)

    legacy_raw = os.getenv("HOTPOT_DASHBOARD_INSTANCES", "").strip()
    if legacy_raw:
        try:
            values = json.loads(legacy_raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                "HOTPOT_DASHBOARD_INSTANCES must be valid JSON"
            ) from exc
        if not isinstance(values, list) or not values:
            raise RuntimeError(
                "HOTPOT_DASHBOARD_INSTANCES must be a non-empty JSON list"
            )
        cloudflare = _legacy_cloudflare(
            os.getenv("HOTPOT_CLOUDFLARE_TARGETS", "")
        )
        apps: list[RegistryApp] = []
        seen: set[str] = set()
        for value in values:
            table = _required_table(
                value, context="Each dashboard instance"
            )
            instance_id = _clean_id(table.get("id"))
            if instance_id in seen:
                raise RuntimeError(f"Duplicate app id: {instance_id}")
            seen.add(instance_id)
            name = str(table.get("name") or instance_id).strip()
            if not name:
                raise RuntimeError(
                    f"App {instance_id!r} name must not be blank"
                )
            apps.append(
                RegistryApp(
                    instance_id=instance_id,
                    name=name,
                    url=_clean_url(
                        table.get("url"), instance_id=instance_id
                    ),
                    profiles=(),
                    service=None,
                    cloudflare=cloudflare.get(instance_id),
                    credentials=None,
                )
            )
        return AppRegistry(apps=tuple(apps), source="legacy-environment")

    default_path = Path("/config/apps.toml")
    if default_path.is_file():
        return load_app_registry(default_path)
    raise RuntimeError(
        "Configure HOTPOT_APP_REGISTRY or legacy HOTPOT_DASHBOARD_INSTANCES"
    )
