import contextlib
from dataclasses import replace
import unittest

from hotpot.firewall_policy import Policy, compile_policy
from hotpot.firewall_snapshot import parse_snapshot, review_plan
from hotpot.firewall_transaction import (
    RecoveryRequired, TransactionError, apply_review, approval_digest, rollback_review,
)

BASE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
[1:20] -A FORWARD -j DOCKER-USER
[0:0] -A DOCKER-USER -j RETURN
COMMIT
"""
POLICY = Policy("172.20.7.250", 8080, "192.168.50.10", 8121, "bond0",
                ("192.168.50.0/24",), "br-test")
V6 = Policy("fd00:1::2", 80, "fd00:2::2", 8080, "eth0", ("fd00:2::/64",))


def applied(before, policies):
    rules = compile_policy(policies)[before.family]
    return replace(before, rules={**before.rules, **rules,
                    "DOCKER-USER": (("-j", "HOTPOT-BACKEND"), ("-j", "RETURN")),
                    "INPUT": (("-j", "HOTPOT-LISTENER"),)},
                   policies={**before.policies, "HOTPOT-BACKEND": "-", "HOTPOT-LISTENER": "-"})


class Harness:
    def __init__(self, before, after):
        self.current, self.before, self.after = before, before, after
        self.calls = []
        self.mode = None
        self.locked = False

    @contextlib.contextmanager
    def lock(self):
        assert not self.locked
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def capture(self):
        assert self.locked
        if self.mode == "capture-fail":
            raise RuntimeError("unavailable")
        return self.current

    def restore(self, argv, script):
        assert self.locked
        self.calls.append((argv, script))
        attempt = len(self.calls)
        if "--test" in argv:
            if self.mode == "test-fail":
                raise RuntimeError("unsupported")
            if self.mode == "stale":
                self.current = replace(self.current, policies={})
            return
        if self.mode == "unchanged":
            raise RuntimeError("failed before commit")
        if self.mode == "unknown":
            self.current = replace(self.current, rules={})
            raise RuntimeError("unknown")
        if self.mode == "post-fail":
            self.current = replace(self.current, rules={})
            return
        self.current = self.after if self.current == self.before else self.before
        if self.mode == "committed-error" and attempt == 2:
            raise RuntimeError("lost response")
        if self.mode == "rollback-fail" and attempt == 4:
            self.current = replace(self.current, rules={})
            raise RuntimeError("rollback failure")
        if self.mode == "rollback-post-fail" and attempt == 4:
            self.current = replace(self.current, rules={})


class TransactionTest(unittest.TestCase):
    def setUp(self):
        self.before = parse_snapshot(BASE, 4, "iptables-nft")
        self.after = applied(self.before, [POLICY])
        self.plan = review_plan(self.before, [POLICY])
        self.h = Harness(self.before, self.after)

    def apply(self, approval=None, policies=None, previous=None, plan=None):
        plan = self.plan if plan is None else plan
        return apply_review(plan, approval_digest(plan) if approval is None else approval,
                            [POLICY] if policies is None else policies, previous,
                            self.h.capture, self.h.restore, self.h.lock())

    def rollback(self):
        return rollback_review(self.plan, approval_digest(self.plan, "rollback"),
                               [POLICY], None, self.before, self.h.capture,
                               self.h.restore, self.h.lock())

    def test_install_and_rollback_exact_delta(self):
        self.assertEqual(self.apply(), self.before)
        self.assertEqual(self.h.current, self.after)
        self.assertEqual(len(self.h.calls), 2)
        argv, script = self.h.calls[1]
        self.assertEqual(argv, ("iptables-restore", "--noflush", "--wait", "5"))
        self.assertEqual(self.h.calls[0], ((*argv, "--test"), script))
        self.assertIn("-N HOTPOT-BACKEND\n-I DOCKER-USER 1 -j HOTPOT-BACKEND\n", script)
        self.assertIn("-N HOTPOT-LISTENER\n-I INPUT 1 -j HOTPOT-LISTENER\n", script)
        self.assertIn("-A HOTPOT-BACKEND -p tcp -d 172.20.7.250/32 --dport 8080 -j DROP", script)
        self.assertNotIn("-F", script)
        self.rollback()
        self.assertEqual(self.h.current, self.before)
        _, delta = self.h.calls[-1]
        self.assertIn("-D DOCKER-USER -j HOTPOT-BACKEND\n-X HOTPOT-BACKEND", delta)
        self.assertIn("-D INPUT -j HOTPOT-LISTENER\n-X HOTPOT-LISTENER", delta)
        self.assertNotIn("-F", delta)

    def test_update_noop_and_ipv6(self):
        newer = replace(POLICY, backend_port=8081)
        self.before = self.after
        self.after = applied(self.before, [newer])
        self.h = Harness(self.before, self.after)
        self.plan = review_plan(self.before, [newer], [POLICY])
        self.apply(policies=[newer], previous=[POLICY])
        script = self.h.calls[1][1]
        self.assertIn("-D HOTPOT-BACKEND -p tcp -d 172.20.7.250/32 --dport 8080 -j DROP", script)
        self.assertIn("-A HOTPOT-BACKEND -p tcp -d 172.20.7.250/32 --dport 8081 -j DROP", script)
        self.assertNotIn("-N", script)
        self.plan = review_plan(self.after, [newer], [newer])
        self.assertEqual(self.apply(policies=[newer], previous=[newer]), self.after)
        self.assertEqual(len(self.h.calls), 2)
        rollback_review(self.plan, approval_digest(self.plan, "rollback"), [newer], [newer],
                        self.after, self.h.capture, self.h.restore, self.h.lock())
        self.assertEqual(len(self.h.calls), 2)
        self.before = parse_snapshot(BASE, 6, "iptables-legacy")
        self.after = applied(self.before, [V6])
        self.h = Harness(self.before, self.after)
        self.plan = review_plan(self.before, [V6])
        self.apply(policies=[V6])
        self.assertEqual(self.h.calls[-1][0][0], "ip6tables-restore")

    def test_reject_unapproved_stale_and_dual_family(self):
        for approval in ("wrong", 42, "é"):
            with self.assertRaises(ValueError):
                self.apply(approval=approval)
        with self.assertRaises(ValueError):
            approval_digest(self.plan, "unknown")
        with self.assertRaises(ValueError):
            self.apply(policies=iter([POLICY, V6]))
        self.h.current = replace(self.before, policies={})
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.h.calls, [])

    def test_failed_restore_paths(self):
        for mode, error, count in (
            ("test-fail", TransactionError, 1), ("unchanged", TransactionError, 2),
            ("committed-error", TransactionError, 4), ("unknown", RecoveryRequired, 2),
            ("post-fail", RecoveryRequired, 2), ("stale", RecoveryRequired, 1),
            ("capture-fail", RecoveryRequired, 0),
        ):
            with self.subTest(mode=mode):
                self.h = Harness(self.before, self.after)
                self.h.mode = mode
                with self.assertRaises(error):
                    self.apply()
                self.assertEqual(len(self.h.calls), count)
                if mode == "committed-error":
                    self.assertEqual(self.h.current, self.before)

    def test_unknown_backend_refused(self):
        before = replace(self.before, backend="native-nftables")
        self.plan = review_plan(before, [POLICY])
        self.h = Harness(before, applied(before, [POLICY]))
        with self.assertRaises(TransactionError):
            self.apply()
        self.assertEqual(self.h.calls, [])

    def test_rollback_refuses_drift_and_handles_failure(self):
        self.apply()
        self.h.current = replace(self.after, rules={})
        with self.assertRaises(RecoveryRequired):
            self.rollback()
        for mode in ("rollback-fail", "rollback-post-fail"):
            self.h = Harness(self.before, self.after)
            self.apply()
            self.h.mode = mode
            with self.assertRaises(RecoveryRequired):
                self.rollback()
            self.assertEqual(len(self.h.calls), 4)
