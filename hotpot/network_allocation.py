"""Offline static IPv4 allocation for an existing, explicitly inventoried bridge.

This module does not discover networks, call Docker, probe IPs, or apply changes.
A plan is only valid against the caller's complete, current inventory.
"""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
import re


MAX_ENTRIES = 4096
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


class AllocationError(ValueError):
    """The supplied topology cannot safely support a static allocation."""


@dataclass(frozen=True)
class StaticAddressPlan:
    subnet: str
    gateway: str
    dynamic_pool: str
    target: str
    previous_address: str | None
    static_address: str
    reason: str
    unchanged_assignments: tuple[tuple[str, str], ...]


def _name(value: object) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise AllocationError("invalid or ambiguous service identity")
    return value


def _address(value: object) -> IPv4Address:
    if not isinstance(value, str) or len(value) > 15:
        raise AllocationError("expected a canonical IPv4 address")
    try:
        address = ip_address(value)
    except ValueError as exc:
        raise AllocationError("invalid IPv4 address") from exc
    if not isinstance(address, IPv4Address):
        raise AllocationError("IPv6 allocation is not supported")
    return address


def _network(value: object) -> IPv4Network:
    if not isinstance(value, str) or "/" not in value or len(value) > 43:
        raise AllocationError("expected an explicit IPv4 CIDR")
    try:
        network = ip_network(value, strict=True)
    except ValueError as exc:
        raise AllocationError("invalid or noncanonical CIDR") from exc
    if not isinstance(network, IPv4Network):
        raise AllocationError("IPv6 allocation is not supported")
    if value != network.with_prefixlen:
        raise AllocationError("expected a canonical IPv4 CIDR")
    return network


def _usable(address: IPv4Address, subnet: IPv4Network) -> bool:
    return subnet.network_address < address < subnet.broadcast_address


def _bounded_list(values: object, label: str) -> list | tuple:
    if not isinstance(values, (list, tuple)) or len(values) > MAX_ENTRIES:
        raise AllocationError(f"invalid or excessive {label} inventory")
    return values


def plan_static_address(
    *,
    driver: str,
    ipv6_enabled: bool,
    subnets: list[str] | tuple[str, ...],
    gateway: str,
    dynamic_pool: str,
    assignments: dict[str, str],
    other_networks: list[str] | tuple[str, ...],
    reserved_addresses: list[str] | tuple[str, ...],
    target: str,
    new_target: bool = False,
    preferred: str | None = None,
) -> StaticAddressPlan:
    """Preserve a bridge, its pool, gateway and every non-target assignment.

    The operator must provide all occupied/reserved addresses and every
    relevant LAN/other Docker CIDR, including stopped-container reservations.
    Missing dynamic allocation evidence is intentionally not guessed. New
    targets must be explicitly declared; a stable existing address outside
    the dynamic pool is retained unless an explicit safe preference differs.
    The algorithm uses the highest free host address outside that pool.
    """
    target = _name(target)
    if type(new_target) is not bool:
        raise AllocationError("new_target must be an explicit boolean")
    if driver != "bridge" or ipv6_enabled is not False:
        raise AllocationError("only explicitly IPv4-only bridge networks are supported")
    existing_subnets = _bounded_list(subnets, "bridge subnet")
    if len(existing_subnets) != 1:
        raise AllocationError("exactly one existing bridge subnet is required")
    network = _network(existing_subnets[0])
    pool = _network(dynamic_pool)
    router = _address(gateway)
    if network.num_addresses < 4 or not _usable(router, network):
        raise AllocationError("gateway is not a usable host in the existing subnet")
    if not pool.subnet_of(network) or pool == network:
        raise AllocationError("dynamic pool must be a proper subnet of the existing bridge")
    for raw in _bounded_list(other_networks, "other network"):
        if network.overlaps(_network(raw)):
            raise AllocationError("existing bridge overlaps another Docker or LAN network")

    reserved = {router}
    for raw in _bounded_list(reserved_addresses, "reserved address"):
        address = _address(raw)
        if not _usable(address, network) or address in reserved:
            raise AllocationError("invalid or duplicate reserved address")
        reserved.add(address)

    if not isinstance(assignments, dict) or len(assignments) > MAX_ENTRIES:
        raise AllocationError("invalid or excessive assignment inventory")
    occupied = {}
    seen = set()
    for owner, raw in assignments.items():
        owner = _name(owner)
        address = _address(raw)
        if not _usable(address, network) or address in seen or address in reserved:
            raise AllocationError("invalid, reserved or multiply assigned address")
        occupied[owner] = address
        seen.add(address)

    previous = occupied.get(target)
    if (previous is None) != new_target:
        raise AllocationError("target identity is absent or already assigned inconsistently")
    blocked = reserved | {address for owner, address in occupied.items() if owner != target}

    if preferred is not None:
        chosen = _address(preferred)
        if not _usable(chosen, network) or chosen in pool or chosen in blocked:
            raise AllocationError("preferred address is unavailable or inside the dynamic pool")
        reason = "explicit-preferred"
    elif previous is not None and previous not in pool:
        chosen = previous
        reason = "preserved-existing-address"
    else:
        # Skip the pool as one interval and check only occupied/reserved
        # addresses; do not materialize or scan a potentially large subnet.
        candidate = int(network.broadcast_address) - 1
        low = int(network.network_address) + 1
        blocked_numbers = {int(address) for address in blocked}
        while candidate >= low:
            if int(pool.network_address) <= candidate <= int(pool.broadcast_address):
                candidate = int(pool.network_address) - 1
            elif candidate in blocked_numbers:
                candidate -= 1
            else:
                break
        if candidate < low:
            raise AllocationError("no free static host address outside the dynamic pool")
        chosen = IPv4Address(candidate)
        reason = "allocated-highest-free"

    return StaticAddressPlan(
        subnet=network.with_prefixlen,
        gateway=str(router),
        dynamic_pool=pool.with_prefixlen,
        target=target,
        previous_address=str(previous) if previous is not None else None,
        static_address=str(chosen),
        reason=reason,
        unchanged_assignments=tuple(
            sorted((owner, str(address)) for owner, address in occupied.items() if owner != target)
        ),
    )
