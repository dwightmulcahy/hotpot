"""Resolve explicit dual-ingress metadata without enabling either runtime.

This is a pure binding/validation primitive. It never reads secrets, opens
listeners, accesses Docker/network state, or authorizes a deployment.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
import re
from urllib.parse import urlsplit

from .app_registry import AppRegistry, RegistryCredentials, _core_bind


_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_PRIVATE = tuple(ip_network(item) for item in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_OVERRIDES = tuple(
    name + suffix
    for name in ("HOTPOT_ADMIN_TOKEN", "HOTPOT_COLLECTOR_TOKEN", "HOTPOT_POLICY_TOKEN")
    for suffix in ("", "_FILE")
)


@dataclass(frozen=True)
class IngressBinding:
    """Internal logical binding; do not serialize private fields to a dashboard."""

    application_id: str
    instance_id: str
    ingress: str
    profiles: tuple[str, ...]
    service: str
    dashboard_url: str = field(repr=False)
    credentials: RegistryCredentials = field(repr=False)
    bind: str = field(repr=False)
    port: int
    client_ip_mode: str
    trusted_proxy_cidrs: tuple[str, ...] = field(repr=False)
    upstream_protocol: str = field(repr=False)
    upstream_host: str = field(repr=False)
    upstream_port: int
    network_mode: str = "host"
    bind_network: str | None = field(default=None, repr=False)
    publication_address: str | None = field(default=None, repr=False)
    publication_port: int | None = None


def _refs(credentials):
    if not isinstance(credentials, RegistryCredentials):
        raise RuntimeError("Explicit per-core credentials required")
    return (credentials.collector_token_file, credentials.policy_token_file)


def _scoped_credentials(instance_id, credentials):
    prefix = f"/run/secrets/{instance_id}/"
    refs = _refs(credentials)
    if (refs[0] == refs[1] or any(not isinstance(ref, str) or not ref.startswith(prefix)
                                 or not _NAME.fullmatch(ref[len(prefix):]) for ref in refs)):
        raise RuntimeError("Invalid per-core credential scope")
    return set(refs)


def _private(address):
    return address.version == 4 and any(address in network for network in _PRIVATE)


def _trust(listener, desired):
    if listener.ingress == "lan":
        if listener.scope != "host" or not listener.cidrs or listener.network is not None or listener.trusted_peer is not None:
            raise RuntimeError("Unsupported direct LAN listener binding")
        return "direct", ()
    if listener.ingress != "trusted-proxy" or listener.cidrs:
        raise RuntimeError("Unsupported trusted listener binding")
    if listener.scope == "host":
        # No arbitrary 127/8 peer inference. Host-local processes sharing
        # this exact loopback still require physical/operator trust review.
        if listener.network is not None or listener.trusted_peer is not None:
            raise RuntimeError("Invalid host listener scope")
        if listener.address == "127.0.0.1":
            return "cloudflare", ("127.0.0.1/32",)
        if listener.address == "::1":
            return "cloudflare", ("::1/128",)
        raise RuntimeError("Unsupported loopback listener binding")
    if listener.scope != "private-network" or not listener.network or listener.network == desired.network:
        raise RuntimeError("Trusted listener requires a dedicated network")
    try:
        peer = ip_network(listener.trusted_peer, strict=True)
        address = ip_address(listener.address)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Invalid private trusted listener binding") from exc
    if (peer.version != 4 or peer.prefixlen != 32 or not _private(peer.network_address)
            or not _private(address) or peer.network_address == address):
        raise RuntimeError("Trusted network requires a distinct private IPv4 /32 peer")
    return "cloudflare", (str(peer),)


def resolve_ingress_binding(registry: AppRegistry, own_id: str) -> IngressBinding:
    """Resolve exactly one explicit own core ID, not an app/service alias."""
    if registry.schema_version != 2 or not isinstance(own_id, str) or not _ID.fullmatch(own_id):
        raise RuntimeError("Explicit schema-2 core identity required")
    matches = [
        (app, core)
        for app in registry.apps if app.desired is not None
        for core in app.desired.ingress_cores if core.instance_id == own_id
    ]
    if len(matches) != 1:
        raise RuntimeError("Ingress core identity absent or ambiguous")
    app, core = matches[0]
    desired = app.desired
    if not desired.tunnel_id or app.cloudflare is None:
        raise RuntimeError("Explicit trusted ingress requires tunnel and Cloudflare target")
    if type(desired.public_only) is not bool:
        raise RuntimeError("Invalid public-only scope")
    expected = 1 if desired.public_only else 2
    expected_kinds = {"trusted-proxy"} if desired.public_only else {"lan", "trusted-proxy"}
    if len(desired.ingress_cores) != expected or len(desired.listeners) != expected:
        raise RuntimeError("Explicit core/listener count does not match desired ingress scope")
    endpoints = [(item.address, item.port) for item in desired.listeners]
    if (any(len({getattr(item, attr) for item in desired.ingress_cores}) != expected
            for attr in ("instance_id", "service", "dashboard_url"))
            or len(set(endpoints)) != expected or {item.ingress for item in desired.listeners} != expected_kinds
            or {(item.listener_address, item.listener_port) for item in desired.ingress_cores} != set(endpoints)):
        raise RuntimeError("Ambiguous core/listener mapping")
    listener = next(item for item in desired.listeners
                    if (item.address, item.port) == (core.listener_address, core.listener_port))
    if listener.ingress == ("trusted-proxy" if desired.public_only else "lan"):
        if (sum(other.instance_id == own_id for other in registry.apps) != 1
                or (core.instance_id, core.service, core.dashboard_url, core.credentials) != (
                    app.instance_id, app.service, app.url, app.credentials)):
            if desired.public_only:
                raise RuntimeError("Primary public-only core must match application identity")
            raise RuntimeError("Primary LAN core must match application identity")
    elif any(other.instance_id == own_id for other in registry.apps):
        raise RuntimeError("Trusted core conflicts with primary application identity")
    refs = _scoped_credentials(own_id, core.credentials)
    for other in registry.apps:
        if other.instance_id != own_id and other.credentials is not None and refs.intersection(_refs(other.credentials)):
            raise RuntimeError("Core credential scope conflicts with application metadata")
        if other.desired is not None:
            for sibling in other.desired.ingress_cores:
                if sibling.instance_id != own_id and refs.intersection(_refs(sibling.credentials)):
                    raise RuntimeError("Core credential scope conflicts with another core")
    mode, trust = _trust(listener, desired)
    network_mode, bind, bind_port, bind_network = _core_bind(core, listener, desired.network)
    if bind == desired.backend_address or any(bind == item.trusted_peer.split("/")[0]
                                               for item in desired.listeners if item.trusted_peer):
        raise RuntimeError("Core bind conflicts with backend or trusted peer")
    lan_publication = network_mode == "bridge" and listener.ingress == "lan"
    if lan_publication and any(bind == item.address for item in desired.listeners):
        raise RuntimeError("LAN bridge bind conflicts with a declared listener")
    return IngressBinding(
        app.instance_id, core.instance_id, listener.ingress, app.profiles, core.service,
        core.dashboard_url, core.credentials, bind, bind_port,
        mode, trust, desired.backend_protocol, desired.backend_address or desired.backend_service,
        desired.backend_port, network_mode, bind_network,
        listener.address if lan_publication else None,
        listener.port if lan_publication else None,
    )


def validate_logical_configuration(
    binding: IngressBinding, *, bind: str, port: int, upstream: str,
    client_ip_mode: str, trusted_proxy_cidrs: tuple[str, ...],
    credential_environment: Mapping[str, str | None],
) -> None:
    """Reject logical mismatch; this is not evidence of effective networking."""
    if bind != binding.bind or type(port) is not int or port != binding.port:
        raise RuntimeError("Core bind/port does not match explicit listener")
    if (client_ip_mode != binding.client_ip_mode
            or not isinstance(trusted_proxy_cidrs, tuple)
            or trusted_proxy_cidrs != binding.trusted_proxy_cidrs):
        raise RuntimeError("Core trust mode or peer scope does not match explicit listener")
    if not isinstance(credential_environment, Mapping) or any(
            credential_environment.get(name) not in (None, "") for name in _OVERRIDES):
        raise RuntimeError("Global or environment credential overrides are prohibited for mixed ingress")
    if not isinstance(upstream, str) or len(upstream) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in upstream):
        raise RuntimeError("Invalid upstream configuration")
    try:
        parsed = urlsplit(upstream)
        if (parsed.scheme != binding.upstream_protocol or parsed.hostname != binding.upstream_host.lower()
                or parsed.port != binding.upstream_port or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment or "?" in upstream or "#" in upstream):
            raise ValueError()
    except ValueError as exc:
        raise RuntimeError("Core upstream does not match explicit backend identity") from exc


def ingress_groups(registry: AppRegistry) -> tuple[dict, ...]:
    """Safe grouping metadata only; no routes, addresses, tokens or file references."""
    result = []
    for app in sorted(registry.apps, key=lambda item: item.instance_id):
        if app.desired is None or not app.desired.ingress_cores:
            cores = ({"instance_id": app.instance_id, "ingress": "legacy"},)
        else:
            bindings = [resolve_ingress_binding(registry, item.instance_id)
                        for item in app.desired.ingress_cores]
            cores = tuple({"instance_id": item.instance_id, "ingress": item.ingress}
                          for item in sorted(bindings, key=lambda value: value.instance_id))
        result.append({"application_id": app.instance_id, "cores": cores})
    return tuple(result)
