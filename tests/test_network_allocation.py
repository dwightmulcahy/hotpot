from __future__ import annotations

import unittest

from hotpot.network_allocation import AllocationError, MAX_ENTRIES, plan_static_address


class StaticAllocationTests(unittest.TestCase):
    def base(self, **changes):
        # Synthetic topology: split a small dynamic pool from the full bridge.
        # Preserve a worker in the pool and a separately pinned container.
        fixture = {
            "driver": "bridge", "ipv6_enabled": False, "subnets": ["10.80.0.0/22"],
            "gateway": "10.80.0.1",
            "dynamic_pool": "10.80.0.0/24",
            "assignments": {
                "sample-web": "10.80.0.10",
                "sample-worker": "10.80.0.11",
                "other-service": "10.80.3.254",
            },
            "other_networks": ["10.81.0.0/22", "192.0.2.0/24"],
            "reserved_addresses": ["10.80.3.253"],
            "target": "sample-web",
        }
        fixture.update(changes)
        return fixture

    def test_deterministic_allocation_preserves_worker_and_existing_network(self):
        fixture = self.base()
        plan = plan_static_address(**fixture)
        self.assertEqual(plan.static_address, "10.80.3.252")
        self.assertEqual(plan.previous_address, "10.80.0.10")
        self.assertEqual(plan.subnet, fixture["subnets"][0])
        self.assertEqual(plan.gateway, fixture["gateway"])
        self.assertEqual(plan.dynamic_pool, fixture["dynamic_pool"])
        self.assertEqual(plan.unchanged_assignments, (
            ("other-service", "10.80.3.254"),
            ("sample-worker", "10.80.0.11"),
        ))
        reordered = self.base(assignments=dict(reversed(list(fixture["assignments"].items()))))
        self.assertEqual(plan_static_address(**reordered), plan)
        self.assertEqual(fixture["assignments"]["sample-web"], "10.80.0.10")
        self.assertEqual(plan.reason, "allocated-highest-free")

    def test_preserve_current_safe_address_and_explicit_preference(self):
        fixture = self.base()
        fixture["assignments"]["sample-web"] = "10.80.3.201"
        plan = plan_static_address(**fixture)
        self.assertEqual(plan.static_address, "10.80.3.201")
        self.assertEqual(plan.reason, "preserved-existing-address")
        preferred = plan_static_address(**fixture, preferred="10.80.3.202")
        self.assertEqual(preferred.static_address, "10.80.3.202")
        self.assertEqual(preferred.reason, "explicit-preferred")
        # The target owns its current address and can explicitly retain it.
        self.assertEqual(plan_static_address(**fixture, preferred="10.80.3.201").static_address,
                         "10.80.3.201")
        for address in ("10.80.0.11", "10.80.3.254", "10.80.3.253", "10.80.0.1",
                        "10.80.0.0", "10.80.3.255", "10.81.3.9"):
            with self.subTest(address=address), self.assertRaises(AllocationError):
                plan_static_address(**fixture, preferred=address)

    def test_new_target_requires_explicit_absence(self):
        fixture = self.base(target="new-app", new_target=True)
        plan = plan_static_address(**fixture)
        self.assertIsNone(plan.previous_address)
        self.assertEqual(plan.static_address, "10.80.3.252")
        self.assertEqual(len(plan.unchanged_assignments), 3)
        for changes in ({"target": "new-app"}, {"new_target": True}, {"new_target": 1}):
            with self.subTest(changes=changes), self.assertRaises(AllocationError):
                plan_static_address(**self.base(**changes))

    def test_skip_pool_as_interval_and_fail_when_no_static_address(self):
        # A high-half pool should be skipped as a single interval, including
        # on large networks: the highest free address lies below it.
        plan = plan_static_address(
            driver="bridge", ipv6_enabled=False, subnets=["10.0.0.0/8"], gateway="10.0.0.1", dynamic_pool="10.128.0.0/9",
            assignments={"target": "10.128.0.10"}, other_networks=[],
            reserved_addresses=["10.127.255.255"], target="target",
        )
        self.assertEqual(plan.static_address, "10.127.255.254")
        with self.assertRaisesRegex(AllocationError, "no free static"):
            plan_static_address(
                driver="bridge", ipv6_enabled=False, subnets=["10.90.0.0/29"], gateway="10.90.0.1", dynamic_pool="10.90.0.4/30",
                assignments={"target": "10.90.0.5", "worker": "10.90.0.2"},
                other_networks=[], reserved_addresses=["10.90.0.3"], target="target",
            )

    def test_reject_overlaps_unsupported_network_and_ambiguous_inventory(self):
        failures = [
            {"target": "../sample-web"}, {"target": 1},
            {"driver": "host"}, {"ipv6_enabled": True}, {"ipv6_enabled": None},
            {"subnets": []}, {"subnets": ["10.80.0.0/22", "10.81.0.0/22"]},
            {"subnets": [123]}, {"subnets": ["10.80.0.0"]},
            {"subnets": ["10.80.1.0/22"]}, {"subnets": ["2001:db8::/64"]},
            {"subnets": ["10.80.0.0/255.255.252.0"]},
            {"subnets": ["10.80.0.0/31"]}, {"gateway": "10.81.0.1"},
            {"gateway": "10.80.0.0"}, {"gateway": "10.80.3.255"},
            {"gateway": 1}, {"gateway": "not-an-address"}, {"gateway": "::1"},
            {"dynamic_pool": "10.80.0.0/22"}, {"dynamic_pool": "10.81.0.0/24"},
            {"dynamic_pool": None},
            {"other_networks": ["10.80.1.0/24"]}, {"other_networks": ["10.0.0.0/8"]},
            {"other_networks": ["2001:db8::/64"]}, {"other_networks": None},
            {"other_networks": ["192.0.2.0/24"] * (MAX_ENTRIES + 1)},
            {"reserved_addresses": ["10.80.0.1"]}, {"reserved_addresses": ["10.81.0.1"]},
            {"reserved_addresses": ["10.80.3.253", "10.80.3.253"]},
            {"reserved_addresses": "10.80.3.253"},
            {"assignments": None},
            {"assignments": {str(i): "10.80.0.12" for i in range(MAX_ENTRIES + 1)}},
            {"assignments": {"sample-web": "10.80.0.1"}},
            {"assignments": {"sample-web": "10.80.3.253"}},
            {"assignments": {"sample-web": "10.80.3.255"}},
            {"assignments": {"sample-web": "10.80.0.11", "sample-worker": "10.80.0.11"}},
            {"assignments": {"sample-web": "::ffff:10.80.0.10"}},
            {"assignments": {"": "10.80.0.10"}},
        ]
        for changes in failures:
            with self.subTest(changes=str(changes)[:100]), self.assertRaises(AllocationError):
                plan_static_address(**self.base(**changes))


if __name__ == "__main__":
    unittest.main()
