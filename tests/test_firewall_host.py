import io
import json
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hotpot.firewall_policy import Policy
from hotpot import firewall_host as host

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


def fake_run(argv):
    return "iptables v1.8.10 (nf_tables)" if argv[-1] == "--version" else BASE


def metadata(mode, uid=0, links=1):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)


class HostTest(unittest.TestCase):
    def setUp(self):
        self.record = host.capture_record(fake_run, 4, [POLICY])
        self.identifier, self.payload = host.encode_record(self.record)

    def test_record_review(self):
        parsed, transaction, inputs = host.validate_record(self.record)
        self.assertEqual(parsed.family, 4)
        self.assertEqual(inputs, ((POLICY,), None))
        self.assertEqual(transaction["backend"], "iptables-nft")
        self.assertEqual(host.encode_record(json.loads(self.payload)), (self.identifier, self.payload))
        fresh = host.reconciliation_review(self.record, fake_run)
        self.assertTrue(fresh["unchanged"])
        self.assertEqual(len(fresh["approval_digest"]), 64)
        changed = lambda argv: fake_run(argv).replace("[0:0] -A DOCKER-USER", "[1:2] -A INPUT -j DROP\n[0:0] -A DOCKER-USER")
        self.assertFalse(host.reconciliation_review(self.record, changed)["unchanged"])
        with self.assertRaises(ValueError):
            host.capture_record(fake_run, 5, [POLICY])
        with self.assertRaises(ValueError):
            host.capture_record(fake_run, 6, [POLICY])

    def test_bad_records(self):
        for value in (None, {}, {**self.record, "schema": True},
                      {**self.record, "family": True}, {**self.record, "version": 42},
                      {**self.record, "version": "nft"},
                      {**self.record, "policies": {}},
                      {**self.record, "policies": [{}]},
                      {**self.record, "policies": [{**self.record["policies"][0], "backend": 1}]},
                      {**self.record, "policies": [{**self.record["policies"][0], "lan_cidrs": [1]}]},
                      {**self.record, "previous": {}}):
            with self.subTest(value=type(value)), self.assertRaises(ValueError):
                host.validate_record(value)
        with patch.object(host, "_STATE_MAX", 1), self.assertRaises(ValueError):
            host.encode_record(self.record)

    def test_read_only_runner_and_metadata(self):
        runner = host.ReadOnlyRunner()
        for argv in ((), ("iptables", "-F"), ("sh", "-c"), ("iptables-save", "-t", "nat")):
            with self.assertRaises(ValueError):
                runner(argv)
        with patch.object(host, "_trusted_executable", return_value=("/usr/sbin/iptables", "/usr/sbin/xtables-nft-multi")), patch.object(host, "_bounded_process", return_value="iptables v1.8.10 (nf_tables)") as process:
            self.assertEqual(runner(("iptables", "--version")), "iptables v1.8.10 (nf_tables)")
            process.assert_called_once_with(("/usr/sbin/iptables", "--version"), "/usr/sbin/xtables-nft-multi")
            self.assertEqual(runner(("iptables-save", "-c", "-t", "filter")), "iptables v1.8.10 (nf_tables)")
        for target in ("/usr/sbin/iptables", "/usr/sbin/xtables-legacy-multi"):
            with patch.object(host, "_trusted_executable", return_value=("/usr/sbin/iptables-save", target)), self.assertRaises(ValueError):
                runner(("iptables-save", "-c", "-t", "filter"))
        with patch.object(host, "_trusted_executable", return_value=("/usr/sbin/iptables", "/usr/sbin/xtables-legacy-multi")), patch.object(host, "_bounded_process", return_value="iptables v1.8.10 (nf_tables)"), self.assertRaises(ValueError):
            runner(("iptables", "--version"))
        with patch.object(host, "_trusted_executable", return_value=("/usr/sbin/iptables", "/usr/sbin/xtables-legacy-multi")), patch.object(host, "_bounded_process", return_value="iptables v1.8.10 (legacy)"):
            self.assertEqual(runner(("iptables", "--version")), "iptables v1.8.10 (legacy)")
        host._trusted_metadata(metadata(stat.S_IFDIR | 0o755), True)
        host._private_file(metadata(stat.S_IFREG | 0o600))
        for info in (metadata(stat.S_IFREG | 0o777), metadata(stat.S_IFREG | 0o600, uid=1)):
            with self.assertRaises(ValueError):
                host._trusted_metadata(info, False)
        for info in (metadata(stat.S_IFDIR | 0o600), metadata(stat.S_IFREG | 0o600, links=2),
                     metadata(stat.S_IFREG | 0o644)):
            with self.assertRaises(ValueError):
                host._private_file(info)

    def test_fixed_executable(self):
        from pathlib import Path
        def lstat(path):
            return metadata(stat.S_IFREG | 0o755) if path.name.startswith("xtables") else metadata(stat.S_IFDIR | 0o755)
        with patch.object(Path, "lstat", lstat), patch.object(Path, "resolve", return_value=Path("/usr/sbin/xtables-nft-multi")), patch.object(Path, "is_symlink", return_value=False):
            self.assertEqual(host._trusted_executable("iptables")[1].name, "xtables-nft-multi")
        with patch.object(Path, "lstat", lstat), patch.object(Path, "resolve", return_value=Path("/tmp/bad")):
            with self.assertRaises(ValueError):
                host._trusted_executable("iptables")
        def bad_link(path):
            return metadata(stat.S_IFLNK | 0o777, uid=1) if path.name == "iptables" else lstat(path)
        with patch.object(Path, "lstat", bad_link), patch.object(Path, "resolve", return_value=Path("/usr/sbin/xtables-nft-multi")), patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaises(ValueError):
                host._trusted_executable("iptables")
        def non_exec(path):
            return metadata(stat.S_IFREG | 0o600) if path.name.startswith("xtables") else lstat(path)
        with patch.object(Path, "lstat", non_exec), patch.object(Path, "resolve", return_value=Path("/usr/sbin/xtables-nft-multi")), patch.object(Path, "is_symlink", return_value=False):
            with self.assertRaises(ValueError):
                host._trusted_executable("iptables")

    def test_bounded_process(self):
        for case in ("ok", "timeout", "too-big", "exit", "kill", "decode"):
            with self.subTest(case=case):
                proc = MagicMock()
                proc.__enter__.return_value = proc
                proc.wait.return_value = 1 if case == "exit" else 0
                proc.poll.return_value = None if case == "kill" else 0
                selector = MagicMock()
                selector.__enter__.return_value = selector
                selector.select.return_value = [] if case == "timeout" else [True]
                chunk = b"bad" * 100 if case == "too-big" else (b"\xff" if case == "decode" else b"ok")
                with patch.object(host.subprocess, "Popen", return_value=proc) as popen, patch.object(host.selectors, "DefaultSelector", return_value=selector), patch.object(host.os, "read", side_effect=[chunk, b""]), patch.object(host, "_MAX", 20):
                    if case in ("ok", "kill"):
                        self.assertEqual(host._bounded_process(("fixed",), "/trusted"), "ok")
                    else:
                        with self.assertRaises((ValueError, TimeoutError)):
                            host._bounded_process(("fixed",), "/trusted")
                    self.assertEqual(popen.call_args.kwargs["executable"], "/trusted")
                    self.assertEqual(popen.call_args.kwargs["env"]["LC_ALL"], "C")
                    if case == "kill":
                        proc.kill.assert_called_once()

    def test_state_directory(self):
        with self.assertRaises(ValueError):
            host._open_state_dir("relative")
        with patch.object(host.os, "open", side_effect=[1, 2, 3]), patch.object(host.os, "fstat", return_value=metadata(stat.S_IFDIR | 0o700)), patch.object(host.os, "close") as close:
            self.assertEqual(host._open_state_dir("/var/hotpot"), 3)
            self.assertEqual([c.args[0] for c in close.call_args_list], [1, 2])
        with patch.object(host.os, "open", return_value=1), patch.object(host.os, "fstat", return_value=metadata(stat.S_IFDIR | 0o755)), patch.object(host.os, "close"):
            with self.assertRaises(ValueError):
                host._open_state_dir("/var/hotpot")

    def test_no_root_no_state(self):
        with patch.object(host.os, "geteuid", return_value=1000), self.assertRaises(PermissionError):
            host.save_record("/var/hotpot", self.record)
        with patch.object(host.os, "geteuid", return_value=1000), self.assertRaises(PermissionError):
            host.load_record("/var/hotpot", self.identifier)

    def test_save_record(self):
        for failure in (None, "open", "link", "metadata"):
            with self.subTest(failure=failure):
                stream = MagicMock()
                stream.__enter__.return_value = stream
                info = metadata(stat.S_IFREG | (0o644 if failure == "metadata" else 0o600))
                with patch.object(host.os, "geteuid", return_value=0), patch.object(host, "_open_state_dir", return_value=1), patch.object(host.os, "open", side_effect=FileExistsError if failure == "open" else None, return_value=2), patch.object(host.os, "fstat", return_value=info), patch.object(host.os, "fdopen", return_value=stream), patch.object(host.os, "close"), patch.object(host.os, "fsync"), patch.object(host.os, "link", side_effect=FileExistsError if failure == "link" else None) as link, patch.object(host.os, "unlink") as unlink:
                    if failure:
                        with self.assertRaises((ValueError, FileExistsError)):
                            host.save_record("/var/hotpot", self.record)
                        if failure == "open":
                            unlink.assert_not_called()
                    else:
                        self.assertEqual(host.save_record("/var/hotpot", self.record), self.identifier)
                        stream.write.assert_called_once_with(self.payload)
                        self.assertEqual(link.call_args.args[1], self.identifier + ".json")

    def test_load_record(self):
        with patch.object(host.os, "geteuid", return_value=0), self.assertRaises(ValueError):
            host.load_record("/var/hotpot", "../bad")
        for payload in (self.payload, b"bad", json.dumps(self.record).encode()):
            with self.subTest(payload=payload[:20]):
                stream = io.BytesIO(payload)
                identifier = self.identifier if payload != json.dumps(self.record).encode() else host.hashlib.sha256(payload).hexdigest()
                with patch.object(host.os, "geteuid", return_value=0), patch.object(host, "_open_state_dir", return_value=1), patch.object(host.os, "open", return_value=2), patch.object(host.os, "fstat", return_value=metadata(stat.S_IFREG | 0o600)), patch.object(host.os, "fdopen", return_value=stream), patch.object(host.os, "close"):
                    if payload == self.payload:
                        self.assertEqual(host.encode_record(host.load_record("/var/hotpot", identifier)), (identifier, payload))
                    else:
                        with self.assertRaises(ValueError):
                            host.load_record("/var/hotpot", identifier)

    def test_cli(self):
        policy_input = json.dumps({"policies": self.record["policies"], "previous": None})
        def invoke(args, raw=policy_input, uid=0):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(host.os, "geteuid", return_value=uid):
                status = host.main(args, fake_run, io.StringIO(raw), out, err)
            return status, out.getvalue(), err.getvalue()
        status, out, err = invoke(["review", "--family", "4"])
        self.assertEqual(status, 0)
        self.assertFalse(json.loads(out)["saved"])
        self.assertEqual(err, "")
        with patch.object(host, "save_record") as save:
            status, out, _ = invoke(["--save", "review", "--family", "4"])
            self.assertEqual(status, 0)
            self.assertTrue(json.loads(out)["saved"])
            save.assert_called_once()
        with patch.object(host, "load_record", return_value=self.record):
            status, out, _ = invoke(["reconcile", self.identifier])
            self.assertEqual(status, 0)
            self.assertTrue(json.loads(out)["unchanged"])
        for raw, uid in (("{}", 0), (policy_input, 1000), ("bad", 0)):
            status, out, err = invoke(["review", "--family", "4"], raw, uid)
            self.assertEqual(status, 1)
            self.assertEqual(out, "")
            self.assertIn("review refused", err)
        with patch.object(host, "_STATE_MAX", 2):
            self.assertEqual(invoke(["review", "--family", "4"])[0], 1)
