import io
import json
import unittest
from unittest.mock import patch

from hotpot.firewall_host import capture_record, validate_record
from hotpot.firewall_policy import Policy, compile_policy
from hotpot.firewall_transaction import approval_digest
from hotpot import firewall_restart as restart

VERSION = "iptables v1.8.10 (nf_tables)"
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


def configured():
    rules = compile_policy([POLICY])[4]
    text = BASE.replace(":DOCKER-USER - [0:0]", ":DOCKER-USER - [0:0]\n:HOTPOT-BACKEND - [0:0]\n:HOTPOT-LISTENER - [0:0]")
    text = text.replace("[0:0] -A DOCKER-USER -j RETURN",
                        "[0:0] -A DOCKER-USER -j HOTPOT-BACKEND\n[0:0] -A DOCKER-USER -j RETURN")
    text = text.replace("COMMIT", "[0:0] -A INPUT -j HOTPOT-LISTENER\n" + "\n".join(
        "[0:0] -A " + chain + " " + " ".join(rule)
        for chain, entries in rules.items() for rule in entries
    ) + "\nCOMMIT")
    return text


def obs(text=BASE, bridges=None, version=VERSION):
    return {"version": version, "snapshot": text, "bridges": ["br-test"] if bridges is None else bridges}


class RestartTest(unittest.TestCase):
    def setUp(self):
        self.record = capture_record(lambda argv: VERSION if argv[-1] == "--version" else BASE,
                                     4, [POLICY])
        _, plan, _ = validate_record(self.record)
        self.approval = approval_digest(plan)

    def assess(self, observation):
        result = restart.assess_restart(self.record, self.approval, observation)
        self.assertFalse(result["automatic_apply"])
        return result

    def test_boot_and_restart_sequences(self):
        missing_chain = BASE.replace(":DOCKER-USER - [0:0]\n", "").replace(
            "[1:20] -A FORWARD -j DOCKER-USER\n", "").replace(
            "[0:0] -A DOCKER-USER -j RETURN\n", "")
        unready = [None, obs(missing_chain, []), obs(BASE, []),
                   obs(BASE.replace("[1:20] -A FORWARD -j DOCKER-USER\n", ""))]
        for evidence in unready:
            self.assertEqual(self.assess(evidence)["status"], "waiting-readiness")
        observed = iter([*unready, obs(configured())])
        delays = []
        result = restart.wait_readiness(self.record, self.approval, lambda: next(observed), delays.append,
                                        attempts=5, delay=2)
        self.assertEqual(result["status"], "configuration-matched")
        self.assertEqual(result["attempts"], 5)
        self.assertEqual(delays, [2, 2, 2, 2])
        self.assertTrue(result["original_review_stale"])
        result = restart.replay_observations(self.record, self.approval, unready)
        self.assertEqual(result["status"], "unverifiable")
        self.assertEqual(result["reason"], "restart-readiness-timeout")

    def test_drift_and_conflicts(self):
        result = self.assess(obs())
        self.assertEqual(result["status"], "drift")
        self.assertTrue(result["fresh_review_possible"])
        self.assertFalse(result["original_review_stale"])
        changed = BASE.replace("COMMIT", "[1:0] -A INPUT -j DROP\nCOMMIT")
        result = self.assess(obs(changed))
        self.assertTrue(result["original_review_stale"])
        self.assertTrue(result["fresh_review_possible"])
        conflict = BASE.replace("COMMIT", "[0:0] -A INPUT -j HOTPOT-LISTENER\nCOMMIT")
        self.assertEqual(self.assess(obs(conflict))["reason"], "managed-scope-conflict")
        conflict = configured().replace("COMMIT", "[0:0] -A OUTPUT -j HOTPOT-LISTENER\nCOMMIT")
        self.assertEqual(self.assess(obs(conflict))["reason"], "unexpected-managed-reference")
        drift = configured().replace("--dport 8080 -j DROP", "--dport 8081 -j DROP")
        result = self.assess(obs(drift))
        self.assertEqual(result["reason"], "managed-rules-or-hooks-changed")
        self.assertFalse(result["fresh_review_possible"])
        bad_forward = BASE.replace("[1:20] -A FORWARD -j DOCKER-USER", "[1:20] -A FORWARD -j ACCEPT")
        self.assertEqual(self.assess(obs(bad_forward))["reason"], "docker-forward-order-unverified")

    def test_unverifiable(self):
        for version in ("nftables", "iptables v1.8.10 (legacy)", "ip6tables v1.8.10 (nf_tables)"):
            self.assertEqual(self.assess(obs(version=version))["status"], "unverifiable")
        self.assertEqual(self.assess(obs("bad"))["reason"], "unsupported-or-incomplete-capture")
        for observation in ({}, {**obs(), "bridges": "x"}, obs(bridges=["eth0\n"]),
                            obs(bridges=["bridge"] * 257), {**obs(), "snapshot": 1}):
            with self.assertRaises(ValueError):
                self.assess(observation)
        with self.assertRaises(ValueError):
            restart.assess_restart(self.record, "wrong", obs())
        for attempts, delay in ((0, 0), (7, 0), (True, 0), (1, -1), (1, 6)):
            with self.assertRaises(ValueError):
                restart.wait_readiness(self.record, self.approval, lambda: None, lambda _: None,
                                       attempts, delay)
        for samples in ([], [None] * 7, {}):
            with self.assertRaises(ValueError):
                restart.replay_observations(self.record, self.approval, samples)

    def test_offline_cli(self):
        def invoke(samples, approval=self.approval):
            output, error = io.StringIO(), io.StringIO()
            with patch.object(restart, "load_record", return_value=self.record):
                status = restart.main(["--approved-original-digest", approval, "a" * 64],
                                      io.StringIO(json.dumps(samples)), output, error)
            return status, output.getvalue(), error.getvalue()
        status, out, err = invoke([obs(configured())])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out)["status"], "configuration-matched")
        self.assertEqual(err, "")
        self.assertEqual(invoke([None])[0], 2)
        self.assertEqual(invoke([obs()], "wrong")[0], 1)
        with patch.object(restart, "_MAX_INPUT", 1):
            self.assertEqual(invoke([obs()])[0], 1)
