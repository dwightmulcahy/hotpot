"""Roll repeated per-IP block recommendations up into one address-range block.

When several distinct IPs from the same /24 (IPv4) or /48 (IPv6) have each earned
a block-level recommendation inside the look-back window, the scanner is almost
always one operation spread across a hosting provider's block. Hotpot then
recommends a single account-wide Cloudflare IP Access range rule instead of one
rule per address. Range recommendations still require explicit approval.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable

from .global_scoring import CLOUDFLARE_WORKER_SHARED_IP
from .response_recommendations import RANGE_ACTOR_PREFIX

BLOCK_ACTIONS = ("recommend_block", "recommend_long_block")
RANGE_LEVEL = 5


def _env_int(name: str, default: int, minimum: int) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


@dataclass(frozen=True)
class RangeBlockPolicy:
    enabled: bool = True
    min_ips: int = 3
    window_days: int = 7
    duration_hours: int = 168
    ipv4_prefix: int = 24
    ipv6_prefix: int = 48

    @classmethod
    def from_env(cls) -> "RangeBlockPolicy":
        enabled = os.getenv("HOTPOT_RANGE_BLOCK_ENABLED", "true").strip().lower()
        return cls(
            enabled=enabled not in {"0", "false", "no", "off"},
            min_ips=_env_int("HOTPOT_RANGE_BLOCK_MIN_IPS", 3, 2),
            window_days=_env_int("HOTPOT_RANGE_BLOCK_WINDOW_DAYS", 7, 1),
            duration_hours=_env_int("HOTPOT_RANGE_BLOCK_HOURS", 168, 1),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "min_ips": self.min_ips,
            "window_days": self.window_days,
            "duration_hours": self.duration_hours,
            "ipv4_prefix": self.ipv4_prefix,
            "ipv6_prefix": self.ipv6_prefix,
            "approval_required": True,
        }


def range_for_ip(ip: str | None, policy: RangeBlockPolicy) -> ipaddress._BaseNetwork | None:
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return None
    if not address.is_global:
        return None
    prefix = policy.ipv4_prefix if address.version == 4 else policy.ipv6_prefix
    return ipaddress.ip_network(f"{address}/{prefix}", strict=False)


def range_actor_key(network: ipaddress._BaseNetwork) -> str:
    return RANGE_ACTOR_PREFIX + network.with_prefixlen


def network_from_actor_key(actor_key: str) -> ipaddress._BaseNetwork | None:
    if not str(actor_key or "").startswith(RANGE_ACTOR_PREFIX):
        return None
    try:
        return ipaddress.ip_network(actor_key[len(RANGE_ACTOR_PREFIX):], strict=False)
    except ValueError:
        return None


def _overlap_reason(
    network: ipaddress._BaseNetwork, cidrs: Iterable[str], label: str
) -> str | None:
    for raw in cidrs:
        try:
            other = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if other.version == network.version and network.overlaps(other):
            return f"range overlaps {label} {other.with_prefixlen}"
    return None


def range_safety_reasons(
    network: ipaddress._BaseNetwork,
    allow_cidrs: Iterable[str],
    trusted_proxy_cidrs: Iterable[str],
) -> list[str]:
    reasons = [
        reason
        for reason in (
            _overlap_reason(network, allow_cidrs, "allowlist CIDR"),
            _overlap_reason(network, trusted_proxy_cidrs, "trusted proxy CIDR"),
        )
        if reason
    ]
    try:
        if ipaddress.ip_address(CLOUDFLARE_WORKER_SHARED_IP) in network:
            reasons.append("range contains the shared Cloudflare Worker address")
    except ValueError:
        pass
    return reasons


def _evidence(raw: Any) -> dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def range_candidates(
    conn: sqlite3.Connection,
    *,
    now: datetime,
    policy: RangeBlockPolicy,
    allow_cidrs: Iterable[str] = (),
    trusted_proxy_cidrs: Iterable[str] = (),
    only: ipaddress._BaseNetwork | None = None,
) -> list[dict[str, Any]]:
    """Ranges that currently qualify for a range block, as recommendation decisions."""

    if not policy.enabled:
        return []
    allow_cidrs = tuple(allow_cidrs)
    trusted_proxy_cidrs = tuple(trusted_proxy_cidrs)
    cutoff = (now - timedelta(days=policy.window_days)).isoformat()
    rows = conn.execute(
        f"""
        SELECT recommendation_id, actor_key, target_value, status, action,
               evidence_json, created_at, updated_at
        FROM response_recommendations
        WHERE target_type = 'ip'
          AND action IN ({",".join("?" for _ in BLOCK_ACTIONS)})
          AND status != 'dismissed'
          AND COALESCE(updated_at, created_at) >= ?
        ORDER BY updated_at DESC
        """,
        (*BLOCK_ACTIONS, cutoff),
    ).fetchall()

    groups: dict[ipaddress._BaseNetwork, dict[str, dict[str, Any]]] = {}
    for row in rows:
        ip = str(row["target_value"] or "").strip()
        network = range_for_ip(ip, policy)
        if network is None or (only is not None and network != only):
            continue
        members = groups.setdefault(network, {})
        member = members.get(ip)
        evidence = _evidence(row["evidence_json"])
        if member is None:
            member = members[ip] = {
                "ip": ip,
                "actor_key": str(row["actor_key"]),
                "recommendation_ids": [],
                "statuses": set(),
                "evidence": evidence,
            }
        member["recommendation_ids"].append(str(row["recommendation_id"]))
        member["statuses"].add(str(row["status"]))

    decisions: list[dict[str, Any]] = []
    for network, members in sorted(groups.items(), key=lambda item: str(item[0])):
        if len(members) < policy.min_ips:
            continue
        reasons = range_safety_reasons(network, allow_cidrs, trusted_proxy_cidrs)
        if reasons:
            continue
        ips = sorted(members, key=ipaddress.ip_address)
        app_rows = conn.execute(
            f"""
            SELECT instance_id, instance_name,
                   COUNT(*) + COALESCE(SUM(suppressed_before), 0) AS hits
            FROM events
            WHERE client_ip IN ({",".join("?" for _ in ips)}) AND ts >= ?
            GROUP BY instance_id, instance_name
            ORDER BY hits DESC, instance_name ASC
            """,
            (*ips, cutoff),
        ).fetchall()
        evidences = [members[ip]["evidence"] for ip in ips]
        categories: list[str] = []
        apps: list[str] = []
        for ev in evidences:
            for value in ev.get("categories") or []:
                if value not in categories:
                    categories.append(str(value))
            for value in ev.get("apps") or []:
                if value not in apps:
                    apps.append(str(value))
        for row in app_rows:
            if str(row["instance_name"]) not in apps:
                apps.append(str(row["instance_name"]))
        seen = [str(ev.get(key) or "") for ev in evidences for key in ("first_seen", "last_seen")]
        seen = [value for value in seen if value]
        network_info = next(
            (dict(ev["network"]) for ev in evidences if isinstance(ev.get("network"), dict) and ev["network"]),
            {},
        )
        size = network.num_addresses
        cidr = network.with_prefixlen
        evidence = {
            "range": True,
            "range_cidr": cidr,
            "range_addresses": size,
            "member_ips": ips,
            "member_actor_keys": [members[ip]["actor_key"] for ip in ips],
            "member_recommendation_ids": sorted(
                {rid for ip in ips for rid in members[ip]["recommendation_ids"]}
            ),
            "member_count": len(ips),
            "window_days": policy.window_days,
            "min_ips": policy.min_ips,
            "global_level": RANGE_LEVEL,
            "global_score": sum(int(ev.get("global_score") or 0) for ev in evidences),
            "observed_hits": sum(int(ev.get("observed_hits") or 0) for ev in evidences),
            "app_count": len({str(row["instance_id"]) for row in app_rows}) or max(
                (int(ev.get("app_count") or 0) for ev in evidences), default=0
            ),
            "category_count": len(categories),
            "apps": apps,
            "categories": categories,
            "instance_ids": [str(row["instance_id"]) for row in app_rows],
            "app_activity": [dict(row) for row in app_rows],
            "first_seen": min(seen) if seen else None,
            "last_seen": max(seen) if seen else None,
            "network": network_info,
            "source_type": "ip_range",
        }
        decisions.append(
            {
                "actor_key": range_actor_key(network),
                "action": "recommend_long_block",
                "confidence": "high",
                "duration_hours": policy.duration_hours,
                "target_type": "ip_range",
                "target_value": cidr,
                "summary": (
                    f"Recommend range block of {cidr} ({len(ips)} attacking IPs in "
                    f"{policy.window_days} days) for about {policy.duration_hours} hours"
                ),
                "evidence": evidence,
            }
        )
    return decisions
