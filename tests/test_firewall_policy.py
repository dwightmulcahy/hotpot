import unittest
from dataclasses import replace
from hotpot.firewall_policy import Policy, compile_policy, check_snapshot


class FirewallPolicyTest(unittest.TestCase):
    def setUp(self):
        self.policy = Policy("172.20.7.250", 8080, "192.168.50.10", 8121,
                             "bond0", ("192.168.50.0/24",), "br-test")

    def test_scoped_rules(self):
        plan = compile_policy([self.policy])
        self.assertEqual(plan[4]["HOTPOT-BACKEND"], (
            ("-i", "br-test", "-o", "br-test", "-p", "tcp", "-d",
             "172.20.7.250/32", "--dport", "8080", "-j", "RETURN"),
            ("-p", "tcp", "-d", "172.20.7.250/32", "--dport", "8080", "-j", "DROP"),
        ))
        self.assertEqual(plan[4]["HOTPOT-LISTENER"], (
            ("-i", "lo", "-p", "tcp", "-d", "192.168.50.10/32", "--dport", "8121", "-j", "RETURN"),
            ("-i", "bond0", "-s", "192.168.50.0/24", "-p", "tcp", "-d",
             "192.168.50.10/32", "--dport", "8121", "-j", "RETURN"),
            ("-p", "tcp", "-d", "192.168.50.10/32", "--dport", "8121", "-j", "DROP"),
        ))
        self.assertEqual(plan[6]["HOTPOT-BACKEND"], ())
        self.assertEqual(plan, compile_policy([self.policy]))

    def test_ipv6_without_workers(self):
        plan = compile_policy([Policy("fd00:1::2", 80, "fd00:2::2", 8080,
                                      "eth0", ("fd00:2::/64",))])
        self.assertEqual(plan[6]["HOTPOT-BACKEND"], (
            ("-p", "tcp", "-d", "fd00:1::2/128", "--dport", "80", "-j", "DROP"),
        ))
        self.assertIn("fd00:2::/64", plan[6]["HOTPOT-LISTENER"][1])

    def test_reject_invalid(self):
        for changes in (
            {"backend": "0.0.0.0"}, {"backend": "224.0.0.1"}, {"backend": "::1"},
            {"backend": "fe80::1"}, {"backend": "::ffff:172.20.7.250"},
            {"backend": "fd00::1%eth0"}, {"backend_port": True},
            {"listener_port": 65536}, {"lan_interface": "eth0+"},
            {"worker_bridge": "lo"}, {"worker_bridge": "bond0"},
            {"listener": "fd00::2"}, {"listener": self.policy.backend},
            {"lan_cidrs": ("0.0.0.0/0",)}, {"lan_cidrs": ("::/64",)},
            {"lan_cidrs": ("127.0.0.0/8",)}, {"lan_cidrs": ("224.0.0.0/4",)},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                compile_policy([replace(self.policy, **changes)])
        with self.assertRaises(ValueError):
            compile_policy([self.policy, self.policy])

    def test_snapshot(self):
        plan = compile_policy([self.policy])
        snapshot = {4: {**plan[4], "DOCKER-USER": (("-j", "HOTPOT-BACKEND"),),
                        "INPUT": (("-j", "HOTPOT-LISTENER"),),
                        "FORWARD": (("-j", "DOCKER-USER"),)}}
        for kind in ("iptables-legacy", "iptables-nft"):
            self.assertEqual(check_snapshot(plan, snapshot, kind), "configuration-matched")
        self.assertEqual(check_snapshot(plan, snapshot, "nftables"), "unverifiable")
        self.assertEqual(check_snapshot(plan, {}, "iptables-nft"), "unverifiable")
        self.assertEqual(check_snapshot(compile_policy([]), {}, "iptables-nft"), "unverifiable")
        for chain in ("DOCKER-USER", "INPUT", "HOTPOT-BACKEND", "HOTPOT-LISTENER", "FORWARD"):
            bad = {4: {**snapshot[4], chain: (("-j", "ACCEPT"),)}}
            self.assertEqual(check_snapshot(plan, bad, "iptables-nft"), "failed")
