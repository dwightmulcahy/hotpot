"""Offline, scoped iptables policy compiler for host-side Hotpot tooling.

This module does not invoke firewall commands or change host state.
"""
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
import re


_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
BACKEND_CHAIN = "HOTPOT-BACKEND"
LISTENER_CHAIN = "HOTPOT-LISTENER"


@dataclass(frozen=True)
class Policy:
    backend: str
    backend_port: int
    listener: str
    listener_port: int
    lan_interface: str
    lan_cidrs: tuple[str, ...]
    worker_bridge: str | None = None


def _address(value):
    addr = ip_address(value)
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_loopback:
        raise ValueError("expected a specific unicast address")
    if getattr(addr, "scope_id", None) or getattr(addr, "ipv4_mapped", None):
        raise ValueError("scoped or mapped addresses unsupported")
    return addr


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("invalid TCP port")
    return str(value)


def _interface(value):
    if not isinstance(value, str) or not _NAME.fullmatch(value) or value == "lo":
        raise ValueError("invalid non-loopback interface")
    return value


def compile_policy(policies):
    """Return canonical IPv4/IPv6 rule tuples, without modifying any firewall.

    Only exact destination addresses and TCP ports are matched; RETURN preserves
    downstream Docker/operator policy, unlike ACCEPT.
    """
    plan = {family: {BACKEND_CHAIN: [], LISTENER_CHAIN: []} for family in (4, 6)}
    targets = set()
    for policy in policies:
        backend, listener = _address(policy.backend), _address(policy.listener)
        backend_port, listener_port = _port(policy.backend_port), _port(policy.listener_port)
        lan = _interface(policy.lan_interface)
        bridge = _interface(policy.worker_bridge) if policy.worker_bridge is not None else None
        if bridge == lan:
            raise ValueError("worker and LAN interfaces must differ")
        if backend.version != listener.version or backend == listener:
            raise ValueError("backend and listener must be distinct addresses in one family")
        for address, port in ((backend, backend_port), (listener, listener_port)):
            key = (address, port)
            if key in targets:
                raise ValueError("duplicate protected endpoint")
            targets.add(key)
        networks = {ip_network(cidr, strict=True) for cidr in policy.lan_cidrs}
        if any(net.version != listener.version or net.prefixlen == 0 or
               net.is_multicast or net.is_loopback for net in networks):
            raise ValueError("LAN CIDRs must be scoped and match listener family")
        rules = plan[backend.version]
        destination = ("-p", "tcp", "-d", str(backend) + "/" + str(backend.max_prefixlen),
                       "--dport", backend_port)
        if bridge:
            rules[BACKEND_CHAIN].append(("-i", bridge, "-o", bridge, *destination, "-j", "RETURN"))
        rules[BACKEND_CHAIN].append((*destination, "-j", "DROP"))
        destination = ("-p", "tcp", "-d", str(listener) + "/" + str(listener.max_prefixlen),
                       "--dport", listener_port)
        rules[LISTENER_CHAIN].append(("-i", "lo", *destination, "-j", "RETURN"))
        for net in sorted(networks):
            rules[LISTENER_CHAIN].append(("-i", lan, "-s", str(net), *destination, "-j", "RETURN"))
        rules[LISTENER_CHAIN].append((*destination, "-j", "DROP"))
    return {family: {chain: tuple(rules) for chain, rules in chains.items()}
            for family, chains in plan.items()}


def check_snapshot(plan, observed, backend_kind):
    """Compare normalized filter-table snapshots, including first-position hooks.

    No successful configuration comparison claims end-to-end protection. The
    caller must obtain snapshots independently and actively verify reachability.
    """
    if backend_kind not in ("iptables-legacy", "iptables-nft") or not any(
        rules for chains in plan.values() for rules in chains.values()
    ):
        return "unverifiable"
    for family, chains in plan.items():
        if not any(chains.values()):
            continue
        snapshot = observed.get(family)
        if snapshot is None:
            return "unverifiable"
        for parent, chain in (("DOCKER-USER", BACKEND_CHAIN), ("INPUT", LISTENER_CHAIN)):
            if tuple(snapshot.get(parent, ()))[:1] != (("-j", chain),):
                return "failed"
            if tuple(snapshot.get(chain, ())) != chains[chain]:
                return "failed"
        # Docker's FORWARD must traverse DOCKER-USER before any other rule.
        if tuple(snapshot.get("FORWARD", ()))[:1] != (("-j", "DOCKER-USER"),):
            return "failed"
    return "configuration-matched"
