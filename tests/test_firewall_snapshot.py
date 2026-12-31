from dataclasses import replace
import unittest

from hotpot.firewall_policy import Policy, compile_policy
from hotpot.firewall_snapshot import (
    capture_snapshot, detect_backend, fingerprint, parse_snapshot, review_plan, validate_freshness,
)

BASE = """# generated
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
[1:20] -A FORWARD -j DOCKER-USER
[0:0] -A DOCKER-USER -j RETURN
COMMIT
"""
BACK = "iptables-nft"
POLICY = Policy("172.20.7.250", 8080, "192.168.50.10", 8121, "bond0",
                ("192.168.50.0/24",), "br-test")


class SnapshotTest(unittest.TestCase):
    def test_capture(self):
        calls = []
        def run(argv):
            calls.append(argv)
            return "iptables v1.8.10 (nf_tables)" if argv[-1] == "--version" else BASE
        snapshot = capture_snapshot(run, 4)
        self.assertEqual(calls, [("iptables", "--version"), ("iptables-save", "-c", "-t", "filter")])
        self.assertEqual(snapshot.counters["FORWARD"], ((1, 20),))
        calls.clear()
        self.assertEqual(capture_snapshot(run, 6).family, 6)
        self.assertEqual(calls[0][0], "ip6tables")
        self.assertEqual(detect_backend("ip6tables v1.8.9 (legacy)"), "iptables-legacy")
        with self.assertRaises(ValueError):
            detect_backend("iptables version unknown")
        with self.assertRaises(ValueError):
            capture_snapshot(run, 5)

    def test_malformed(self):
        for data in (BASE.replace("*filter", "*nat"), BASE.replace("COMMIT", ""),
                     BASE + "*filter", BASE.replace(":INPUT ACCEPT", ":INPUT RANDOM"),
                     BASE.replace(":INPUT ACCEPT [0:0]", ":INPUT ACCEPT missing"),
                     BASE.replace(":OUTPUT ACCEPT [0:0]", ":INPUT ACCEPT [0:0]"),
                     BASE.replace("[1:20] -A", "-A"),
                     BASE.replace("-A FORWARD", "-A UNKNOWN"),
                     BASE.replace(":OUTPUT ACCEPT [0:0]", ""),
                     "x" * 2_000_001):
            with self.subTest(data=data[:80]), self.assertRaises(ValueError):
                parse_snapshot(data, 4, BACK)
        with self.assertRaises(ValueError):
            parse_snapshot(BASE, 3, BACK)

    def test_normalization_and_opaque_rules(self):
        rules = """[2:10] -A INPUT -d 192.168.50.10/32 -i bond0 -p tcp -m tcp --dport 8121 -j DROP
[3:10] -A INPUT -m comment --comment "opaque rule" -j ACCEPT
[4:10] -A INPUT -j DROP -f
[5:10] -A INPUT -d 192.168.50.10/32 -p udp --dport 8121 -j DROP
[6:10] -A INPUT -d 192.168.50.10/32 -p tcp --dport 8121 -j ACCEPT
[7:10] -A INPUT -p tcp -p tcp -d 192.168.50.10/32 --dport 8121 -j DROP
[8:10] -A INPUT -p tcp -j DROP
"""
        snapshot = parse_snapshot(BASE.replace("COMMIT", rules + "COMMIT"), 4, BACK)
        self.assertEqual(snapshot.rules["INPUT"][0],
                         ("-i", "bond0", "-p", "tcp", "-d", "192.168.50.10/32",
                          "--dport", "8121", "-j", "DROP"))
        self.assertEqual(snapshot.rules["INPUT"][1][3], "opaque rule")
        self.assertEqual(snapshot.rules["INPUT"][2], ("-j", "DROP", "-f"))

    def test_review_and_freshness(self):
        snapshot = parse_snapshot(BASE, 4, BACK)
        plan = review_plan(snapshot, [POLICY])
        validate_freshness(snapshot, plan, [POLICY])
        counter_change = replace(snapshot, counters={})
        self.assertEqual(fingerprint(snapshot), fingerprint(counter_change))
        validate_freshness(counter_change, plan, [POLICY])
        for changed in (replace(snapshot, policies={"INPUT": "DROP"}),
                        replace(snapshot, rules={**snapshot.rules, "OUTPUT": (("-j", "DROP"),)})):
            with self.assertRaises(ValueError):
                validate_freshness(changed, plan, [POLICY])
        with self.assertRaises(ValueError):
            validate_freshness(snapshot, {**plan, "hooks": {}}, [POLICY])
        with self.assertRaises(ValueError):
            review_plan(snapshot, [])
        with self.assertRaises(ValueError):
            review_plan(snapshot, [POLICY], [POLICY])

    def test_scope_collisions(self):
        snapshot = parse_snapshot(BASE, 4, BACK)
        plan = compile_policy([POLICY])[4]
        policies = {**snapshot.policies, **{chain: "-" for chain in plan}}
        rules = {**snapshot.rules, **plan, "INPUT": (("-j", "HOTPOT-LISTENER"),),
                 "DOCKER-USER": (("-j", "HOTPOT-BACKEND"), *snapshot.rules["DOCKER-USER"])}
        existing = replace(snapshot, policies=policies, rules=rules)
        self.assertEqual(review_plan(existing, [POLICY], [POLICY])["previous"], plan)
        with self.assertRaises(ValueError):
            review_plan(existing, [POLICY])
        for changed in (
            {**rules, "FORWARD": ()},
            {k: v for k, v in rules.items() if k != "INPUT"},
            {**rules, "OUTPUT": (("-j", "HOTPOT-LISTENER"),)},
            {**rules, "INPUT": (("-j", "HOTPOT-LISTENER"), ("-j", "HOTPOT-LISTENER"))},
            {**rules, "HOTPOT-LISTENER": ()},
        ):
            with self.assertRaises(ValueError):
                review_plan(replace(existing, rules=changed), [POLICY], [POLICY])
