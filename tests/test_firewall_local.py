from contextlib import nullcontext
import io
import json
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from hotpot.firewall_policy import Policy
from hotpot.firewall_host import capture_record, validate_record
from hotpot.firewall_transaction import approval_digest, RecoveryRequired, TransactionError
from hotpot import firewall_local as local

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


class LocalTest(unittest.TestCase):
    def setUp(self):
        self.record = capture_record(lambda argv: "iptables v1.8.10 (nf_tables)"
                                     if argv[-1] == "--version" else BASE, 4, [POLICY])
        self.before, self.plan, self.inputs = validate_record(self.record)
        self.identifier = "a" * 64

    def test_kernel_refusal(self):
        for kernel, release in (("Darwin", "1"), ("Linux", "5.10.60-qnap")):
            with patch.object(local.os, "uname", return_value=SimpleNamespace(sysname=kernel, release=release)):
                with self.assertRaises(ValueError):
                    local._supported_kernel()
        with patch.object(local.os, "uname", return_value=SimpleNamespace(sysname="Linux", release="6.8")):
            local._supported_kernel()

    def test_lock(self):
        for uid, family in ((1, 4), (0, 5)):
            with patch.object(local.os, "geteuid", return_value=uid), self.assertRaises(PermissionError):
                with local.family_lock(family):
                    self.fail("must refuse")
        safe = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        with patch.object(local.os, "geteuid", return_value=0), patch.object(local, "_open_state_dir", return_value=1) as directory, patch.object(local.os, "open", return_value=2) as opened, patch.object(local.os, "fstat", return_value=safe), patch.object(local.os, "close") as close, patch.object(local.fcntl, "flock") as flock:
            with local.family_lock(4):
                directory.assert_called_once_with("/run/hotpot-firewall")
                self.assertEqual(opened.call_args.args[0], "family-4.lock")
                self.assertEqual(opened.call_args.kwargs["dir_fd"], 1)
                self.assertTrue(opened.call_args.args[1] & local.os.O_NOFOLLOW)
                flock.assert_called_once_with(2, local.fcntl.LOCK_EX | local.fcntl.LOCK_NB)
            self.assertEqual(flock.call_args.args, (2, local.fcntl.LOCK_UN))
            self.assertEqual([c.args[0] for c in close.call_args_list], [2, 1])
        with patch.object(local.os, "geteuid", return_value=0), patch.object(local, "_open_state_dir", return_value=1), patch.object(local.os, "open", return_value=2), patch.object(local.os, "fstat", return_value=safe), patch.object(local.os, "close"), patch.object(local.fcntl, "flock", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                with local.family_lock(6):
                    self.fail("must refuse concurrent writer")

    def test_restore_fixed_pair(self):
        reader = SimpleNamespace(_targets={"iptables": "/usr/sbin/xtables-nft-multi"})
        runner = local.RestoreRunner(reader, 4)
        base = ("iptables-restore", "--noflush", "--wait", "5")
        delta = "*filter\nCOMMIT\n"
        with patch.object(local, "_trusted_executable", return_value=("/usr/sbin/iptables-restore", "/usr/sbin/xtables-nft-multi")) as trusted, patch.object(local.subprocess, "run") as run:
            for argv in (base, (*base, "--test")):
                runner(argv, delta)
                self.assertEqual(run.call_args.args[0], ("/usr/sbin/iptables-restore", *argv[1:]))
                kwargs = run.call_args.kwargs
                self.assertEqual(kwargs["input"], delta.encode())
                self.assertEqual(kwargs["executable"], "/usr/sbin/xtables-nft-multi")
                self.assertTrue(kwargs["check"])
                self.assertEqual(kwargs["timeout"], 15)
                self.assertNotIn("shell", kwargs)
            self.assertEqual(trusted.call_args.args, ("iptables-restore",))
        for argv in (("sh", "-c"), ("iptables-restore",), (*base, "-F")):
            with self.assertRaises(ValueError):
                runner(argv, delta)
        for bad in (None, "\x00", "é"):
            with self.assertRaises(ValueError):
                runner(base, bad)
        with patch.object(local, "_MAX_DELTA", 1), self.assertRaises(ValueError):
            runner(base, delta)
        with patch.object(local, "_trusted_executable", return_value=("/usr/sbin/iptables-restore", "/usr/sbin/xtables-legacy-multi")), self.assertRaises(ValueError):
            runner(base, delta)
        reader._targets.clear()
        with patch.object(local, "_trusted_executable", return_value=("/usr/sbin/iptables-restore", "/usr/sbin/xtables-nft-multi")), self.assertRaises(ValueError):
            runner(base, delta)
        with self.assertRaises(ValueError):
            local.RestoreRunner(reader, 5)
        self.assertEqual(local.RestoreRunner(reader, 6).command, "ip6tables")

    def test_restore_runner_failure(self):
        reader = SimpleNamespace(_targets={"iptables": "/usr/sbin/xtables-nft-multi"})
        runner = local.RestoreRunner(reader, 4)
        with patch.object(local, "_trusted_executable", return_value=("/usr/sbin/iptables-restore", "/usr/sbin/xtables-nft-multi")), patch.object(local.subprocess, "run", side_effect=subprocess.TimeoutExpired("fixed", 15)):
            with self.assertRaises(subprocess.TimeoutExpired):
                runner(("iptables-restore", "--noflush", "--wait", "5"), "*filter\nCOMMIT\n")

    def test_execute_gates_and_calls(self):
        with patch.object(local.os, "geteuid", return_value=1000), self.assertRaises(PermissionError):
            local.execute("/state", self.identifier, "apply", "wrong", True)
        with patch.object(local.os, "geteuid", return_value=0), patch.object(local, "_supported_kernel"), patch.object(local, "load_record", return_value=self.record) as load, patch.object(local, "family_lock", return_value=nullcontext()) as lock, patch.object(local, "ReadOnlyRunner") as reader, patch.object(local, "RestoreRunner") as restore, patch.object(local, "apply_review") as apply, patch.object(local, "rollback_review") as rollback, patch.object(local, "capture_snapshot", return_value=self.before) as capture:
            for action, confirmed in (("apply", False), ("other", True)):
                with self.assertRaises(ValueError):
                    local.execute("/state", self.identifier, action, "wrong", confirmed)
            load.assert_not_called()
            with self.assertRaises(ValueError):
                local.execute("/state", self.identifier, "apply", "wrong", True)
            approved = approval_digest(self.plan)
            local.execute("/state", self.identifier, "apply", approved, True)
            self.assertEqual(apply.call_args.args[:4], (self.plan, approved, *self.inputs))
            self.assertEqual(apply.call_args.args[4](), self.before)
            capture.assert_called_once_with(reader.return_value, 4)
            self.assertEqual(apply.call_args.args[5], restore.return_value)
            lock.assert_called_with(4)
            rolled = approval_digest(self.plan, "rollback")
            local.execute("/state", self.identifier, "rollback", rolled, True)
            self.assertEqual(rollback.call_args.args[:5], (self.plan, rolled, *self.inputs, self.before))

    def test_cli(self):
        def invoke(args):
            out, err = io.StringIO(), io.StringIO()
            status = local.main(args, out, err)
            return status, out.getvalue(), err.getvalue()
        with patch.object(local, "load_record", return_value=self.record), patch.object(local, "execute") as run:
            status, out, err = invoke(["describe", self.identifier])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(out)["rollback_digest"], approval_digest(self.plan, "rollback"))
            self.assertIn("HOTPOT-BACKEND", json.loads(out)["desired"])
            self.assertEqual(json.loads(out)["hooks"]["DOCKER-USER"], "HOTPOT-BACKEND")
            self.assertEqual(err, "")
            run.assert_not_called()
            self.assertEqual(invoke(["--approve", "wrong", "describe", self.identifier])[0], 1)
            status, out, err = invoke(["--approve", "approved", "--maintenance-confirmed", "apply", self.identifier])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(out)["status"], "configuration-matched")
            run.assert_called_once_with("/var/lib/hotpot-firewall", self.identifier, "apply", "approved", True)
        for failure, code in ((ValueError, 1), (RecoveryRequired, 3), (TransactionError, 2)):
            with patch.object(local, "execute", side_effect=failure):
                status, out, err = invoke(["apply", self.identifier])
                self.assertEqual(status, code)
                self.assertEqual(out, "")
                self.assertTrue(err)
