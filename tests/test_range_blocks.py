from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dashboard.cloudflare_enforcement import IP_ACCESS_PROVIDER
from dashboard.cloudflare_enforcement_legacy import CloudflareEnforcementError
from dashboard.cloudflare_ip_access import access_expression, access_target
from dashboard.enforcement_plan import build_enforcement_plan
from dashboard.range_blocks import RangeBlockPolicy, range_for_ip
from dashboard.response_enforcement_store import (
    ApprovalResponsePolicy,
    EnforcementStore,
)
from dashboard.runtime import Instance
from dashboard.transactional_production import TransactionalProductionDashboard
from tests.test_cloudflare_free_plan import (
    CloudflareFreePlanEnforcementTests,
    FakeFreePlanEnforcer,
)

RANGE = "45.148.10.0/24"
MEMBERS = ["45.148.10.16", "45.148.10.120", "45.148.10.122"]
APPS = [{"id": "one", "name": "One", "allowlist_cidrs": [], "trusted_proxy_cidrs": []}]


class AccessTargetTests(unittest.TestCase):
    def test_ranges_map_to_cloudflare_ip_range(self) -> None:
        self.assertEqual(access_target("45.148.10.7/24"), ("ip_range", RANGE))
        self.assertEqual(access_target("2001:db8:1::/48"), ("ip_range", "2001:db8:1::/48"))
        self.assertEqual(access_target("45.148.10.7/32"), ("ip", "45.148.10.7"))
        self.assertEqual(access_target("45.148.10.7"), ("ip", "45.148.10.7"))
        self.assertEqual(access_expression(RANGE), "ip.src in {45.148.10.0/24}")
        with self.assertRaises(CloudflareEnforcementError):
            access_target("45.148.0.0/20")

    def test_range_for_ip_ignores_private_addresses(self) -> None:
        policy = RangeBlockPolicy()
        self.assertEqual(str(range_for_ip("45.148.10.99", policy)), RANGE)
        self.assertEqual(str(range_for_ip("2a01:4f8:1:2::5", policy)), "2a01:4f8:1::/48")
        self.assertIsNone(range_for_ip("10.0.0.5", policy))


class RangePlanAndApplyTests(unittest.IsolatedAsyncioTestCase):
    def recommendation(self) -> dict:
        return {
            "recommendation_id": "range_abc",
            "actor_key": "range:" + RANGE,
            "action": "recommend_long_block",
            "target_type": "ip_range",
            "target_value": RANGE,
            "duration_hours": 168,
            "enforcement_expires_at": (
                datetime.now(timezone.utc) + timedelta(days=7)
            ).isoformat(),
            "evidence": {"instance_ids": ["one"]},
        }

    def test_plan_is_one_account_wide_range_rule(self) -> None:
        config = CloudflareFreePlanEnforcementTests().config()
        plan = build_enforcement_plan(self.recommendation(), config)
        self.assertTrue(plan["account_wide"])
        self.assertEqual(plan["provider"], IP_ACCESS_PROVIDER)
        self.assertEqual(plan["zones"][0]["expression"], "ip.src in {45.148.10.0/24}")
        self.assertIn(RANGE, plan["zones"][0]["expected_effect"])

    async def test_apply_and_remove_range_rule(self) -> None:
        enforcer = FakeFreePlanEnforcer(CloudflareFreePlanEnforcementTests().config())
        rules = await enforcer.apply(self.recommendation())
        stored = enforcer.access_rules[("account", "account123")]
        self.assertEqual(len(stored), 1)
        row = next(iter(stored.values()))
        self.assertEqual(row["configuration"], {"target": "ip_range", "value": RANGE})
        self.assertEqual(rules[0]["target_value"], RANGE)
        self.assertEqual(await enforcer.remove(rules), [])
        self.assertEqual(stored, {})


class RangeStoreTests(unittest.IsolatedAsyncioTestCase):
    async def make_store(self, tmp: str) -> EnforcementStore:
        store = EnforcementStore(Path(tmp), retention_days=90)
        store.range_policy = RangeBlockPolicy()
        instance = Instance("one", "One", "http://one")
        now = datetime.now(timezone.utc).isoformat()
        events = [
            {
                "id": index + 1,
                "ts": now,
                "client_ip": ip,
                "attacker_key": ip,
                "source_type": "ip",
                "worker_zone": None,
                "path": "/.env",
                "category": "secret-discovery",
                "scanner": "unknown",
                "action": "tarpit",
                "severity": 2,
                "escalation_level": 1,
            }
            for index, ip in enumerate(MEMBERS + ["45.148.11.1"])
        ]
        await store.ingest(instance, events, len(events))
        return store

    def insert_ip_rec(self, store, ip: str, status: str, *, days_ago: float = 0) -> str:
        ts = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
        rec_id = "rec_" + ip.replace(".", "_")
        conn = store._connect()
        try:
            conn.execute(
                """
                INSERT INTO response_recommendations(
                    recommendation_id, actor_key, action, confidence, status,
                    created_at, updated_at, expires_at, target_type, target_value,
                    duration_hours, summary, evidence_json, enforcement_rules_json
                ) VALUES (?, ?, 'recommend_long_block', 'high', ?, ?, ?, ?, 'ip', ?, 168,
                          'x', ?, ?)
                """,
                (
                    rec_id,
                    ip,
                    status,
                    ts,
                    ts,
                    (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                    ip,
                    json.dumps(
                        {
                            "global_score": 100,
                            "observed_hits": 10,
                            "categories": ["secret-discovery"],
                            "network": {"asn": 48090},
                        }
                    ),
                    json.dumps([{"provider": "ip_access", "rule_id": "r-" + ip}]),
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return rec_id

    def rows(self, store, sql: str, params=()) -> list[sqlite3.Row]:
        conn = store._connect()
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    async def test_three_ips_in_a_range_create_one_pending_range_recommendation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = await self.make_store(tmp)
            for ip in MEMBERS[:2]:
                self.insert_ip_rec(store, ip, "applied")
            policy = ApprovalResponsePolicy()
            await store.sync_response_recommendations(policy, APPS)
            self.assertEqual(
                self.rows(store, "SELECT * FROM response_recommendations WHERE target_type='ip_range'"),
                [],
            )

            self.insert_ip_rec(store, MEMBERS[2], "expired")
            self.insert_ip_rec(store, "45.148.11.1", "applied")  # different /24
            snapshot = await store.sync_response_recommendations(policy, APPS)
            ranges = [r for r in snapshot["recommendations"] if r["target_type"] == "ip_range"]
            self.assertEqual(len(ranges), 1)
            rec = ranges[0]
            self.assertEqual(rec["target_value"], RANGE)
            self.assertEqual(rec["action"], "recommend_long_block")
            self.assertEqual(rec["duration_hours"], 168)
            self.assertEqual(rec["evidence"]["member_ips"], MEMBERS)
            self.assertEqual(rec["evidence"]["instance_ids"], ["one"])
            self.assertEqual(rec["evidence"]["network"], {"asn": 48090})

            # Stable across refreshes: same id, no duplicates.
            again = await store.sync_response_recommendations(policy, APPS)
            ids = [r["recommendation_id"] for r in again["recommendations"] if r["target_type"] == "ip_range"]
            self.assertEqual(ids, [rec["recommendation_id"]])

    async def test_old_dismissed_and_allowlisted_members_do_not_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = await self.make_store(tmp)
            self.insert_ip_rec(store, MEMBERS[0], "applied")
            self.insert_ip_rec(store, MEMBERS[1], "dismissed")
            self.insert_ip_rec(store, MEMBERS[2], "expired", days_ago=8)
            policy = ApprovalResponsePolicy()
            snapshot = await store.sync_response_recommendations(policy, APPS)
            self.assertFalse([r for r in snapshot["recommendations"] if r["target_type"] == "ip_range"])

        with tempfile.TemporaryDirectory() as tmp:
            store = await self.make_store(tmp)
            for ip in MEMBERS:
                self.insert_ip_rec(store, ip, "applied")
            apps = [dict(APPS[0], allowlist_cidrs=["45.148.10.200/32"])]
            snapshot = await store.sync_response_recommendations(policy, apps)
            self.assertFalse([r for r in snapshot["recommendations"] if r["target_type"] == "ip_range"])

    async def test_approval_marks_range_approved_and_suppresses_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = await self.make_store(tmp)
            for ip in MEMBERS:
                self.insert_ip_rec(store, ip, "applied")
            policy = ApprovalResponsePolicy()
            snapshot = await store.sync_response_recommendations(policy, APPS)
            rec = next(r for r in snapshot["recommendations"] if r["target_type"] == "ip_range")

            approved = await store.approve_recommendation(rec["recommendation_id"], policy, APPS)
            self.assertEqual(approved["status"], "approved")
            self.assertEqual(approved["target_type"], "ip_range")
            self.assertTrue(approved["enforcement_expires_at"])

            conn = store._connect()
            try:
                self.assertTrue(
                    store._decision_suppressed_conn(
                        conn, {"target_type": "ip", "target_value": "45.148.10.77"}, ""
                    )
                )
                self.assertFalse(
                    store._decision_suppressed_conn(
                        conn, {"target_type": "ip", "target_value": "45.148.11.77"}, ""
                    )
                )
            finally:
                conn.close()

            await store.mark_applied(rec["recommendation_id"], [{"provider": "ip_access"}])
            members = await store.applied_ip_recommendations_in_range(
                RANGE, exclude_id=rec["recommendation_id"]
            )
            self.assertEqual(sorted(m["target_value"] for m in members), sorted(MEMBERS))

    async def test_approval_refused_when_range_becomes_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = await self.make_store(tmp)
            for ip in MEMBERS:
                self.insert_ip_rec(store, ip, "applied")
            policy = ApprovalResponsePolicy()
            snapshot = await store.sync_response_recommendations(policy, APPS)
            rec = next(r for r in snapshot["recommendations"] if r["target_type"] == "ip_range")
            apps = [dict(APPS[0], allowlist_cidrs=["45.148.10.0/25"])]
            with self.assertRaisesRegex(ValueError, "safety-excluded"):
                await store.approve_recommendation(rec["recommendation_id"], policy, apps)


class SupersedeTests(unittest.IsolatedAsyncioTestCase):
    async def test_applied_range_removes_member_ip_rules(self) -> None:
        removed_rules: list = []
        marked: list = []

        class Store:
            async def applied_ip_recommendations_in_range(self, cidr, exclude_id=None):
                assert cidr == RANGE and exclude_id == "range_1"
                return [
                    {"recommendation_id": "a", "target_value": MEMBERS[0], "enforcement_rules": [{"rule_id": "ra"}]},
                    {"recommendation_id": "b", "target_value": MEMBERS[1], "enforcement_rules": [{"rule_id": "rb"}]},
                ]

            async def mark_removal_result(self, rec_id, errors, reason):
                marked.append((rec_id, errors, reason))

        class Enforcer:
            async def remove(self, rules):
                removed_rules.extend(rules)
                return [{"error": "boom"}] if rules[0]["rule_id"] == "rb" else []

        dashboard = TransactionalProductionDashboard.__new__(TransactionalProductionDashboard)
        dashboard.store = Store()
        dashboard._cloudflare_enforcer = lambda: Enforcer()

        async def audit(**kwargs):
            return None

        dashboard._record_transaction_audit = audit
        result = await dashboard._remove_superseded_ip_rules(
            {"recommendation_id": "range_1", "target_value": RANGE, "target_type": "ip_range"}
        )
        self.assertEqual([r["rule_id"] for r in removed_rules], ["ra", "rb"])
        self.assertEqual([m[2] for m in marked], ["superseded_by_range"] * 2)
        self.assertEqual([r["removed"] for r in result], [True, False])


if __name__ == "__main__":
    unittest.main()
