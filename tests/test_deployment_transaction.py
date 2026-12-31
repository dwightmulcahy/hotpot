import io
import os
import stat
import tempfile
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from scripts import deployment_transaction as tx


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.originals = {"app/compose.yaml": b"old", "app/overlay.yml": None}
        self.proposals = {"app/compose.yaml": b"new", "app/overlay.yml": b"overlay"}
        self.plan = tx.make_plan("demo", self.originals, self.proposals)
        self.workspace = tx.MemoryWorkspace({"app/compose.yaml": b"old",
                                             "unrelated/config.json": b"untouched"})
        self.digest = self.plan["plan_digest"]

    def test_dry_run_apply_and_rollback(self):
        self.assertEqual(self.plan, tx.make_plan("demo", dict(reversed(list(self.originals.items()))),
                                                dict(reversed(list(self.proposals.items())))))
        self.assertNotIn("overlay\u0027", repr(self.plan))
        self.assertEqual(tx.execute(self.workspace, self.plan, self.proposals)["status"], "rehearsed")
        self.assertEqual(self.workspace.read("app/compose.yaml"), b"old")
        with self.assertRaises(tx.TransactionError):
            self.workspace.backup("demo", self.digest)
        with self.assertRaises(tx.TransactionError):
            tx.execute(self.workspace, self.plan, self.proposals, apply=True)
        result = tx.execute(self.workspace, self.plan, self.proposals, apply=True,
                            approved_digest=self.digest)
        self.assertEqual(result["status"], "applied-in-memory")
        record = self.workspace.backup("demo", self.digest)
        self.assertNotIn("b'old'", repr(record))
        with self.assertRaises(FrozenInstanceError):
            record.plan_digest = "other"
        self.assertEqual(self.workspace.read("app/overlay.yml"), b"overlay")
        self.assertEqual(tx.rollback(self.workspace, self.plan, approved_digest=self.digest)["status"],
                         "restored-in-memory")
        tx.rollback(self.workspace, self.plan, approved_digest=self.digest)
        self.assertEqual(self.workspace.read("app/compose.yaml"), b"old")
        self.assertIsNone(self.workspace.read("app/overlay.yml"))
        self.assertEqual(self.workspace.read("unrelated/config.json"), b"untouched")
        with self.assertRaisesRegex(tx.TransactionError, "already exists"):
            tx.execute(self.workspace, self.plan, self.proposals, apply=True, approved_digest=self.digest)

    def test_reject_invalid_plan_and_payload(self):
        invalid_paths = ("../escape.yml", "/absolute.yml", "dir//file.yml", ".env", "file.sh", "",
                         "dir/./file.yml", "foo\\bar.yaml", "a" * 513, 1)
        for path in invalid_paths:
            with self.subTest(path=path), self.assertRaises(tx.TransactionError):
                tx.safe_relative(path)
        for project in ("bad/project", "", None):
            with self.assertRaises(tx.TransactionError):
                tx.make_plan(project, {}, {})
        with self.assertRaises(tx.TransactionError):
            tx.make_plan("demo", [], {})
        with self.assertRaises(tx.TransactionError):
            tx.make_plan("demo", {"foo.yml": b"old"}, {"foo.yml": None})
        with self.assertRaises(tx.TransactionError):
            tx.make_plan("demo", {}, {"foo.yml": b"new"})
        with self.assertRaises(tx.TransactionError):
            tx.fingerprint("text")
        with self.assertRaises(tx.TransactionError):
            tx.fingerprint(b"x" * (tx.MAX_FILE_BYTES + 1))
        with patch.object(tx, "MAX_TOTAL_BYTES", 1), self.assertRaises(tx.TransactionError):
            tx.make_plan("demo", {"foo.yml": b"too much"}, {"foo.yml": b"new"})
        mutations = (
            {},
            {**self.plan, "schema": True},
            {**self.plan, "changes": {}},
            {**self.plan, "changes": [{}]},
            {**self.plan, "changes": self.plan["changes"] * 2},
            {**self.plan, "changes": [{"path": "a.yml", "before_sha256": "bad", "after_sha256": "a"*64}]},
            {**self.plan, "changes": [{"path": "a.yml", "before_sha256": "a"*64, "after_sha256": "a"*64}]},
            {**self.plan, "plan_digest": "a"*64},
        )
        for plan in mutations:
            with self.subTest(plan=plan), self.assertRaises(tx.TransactionError):
                tx.validate_plan(plan)
        with self.assertRaises(tx.TransactionError):
            tx.execute(self.workspace, self.plan, {"app/compose.yaml": b"wrong"})
        with self.assertRaises(tx.TransactionError):
            tx.execute(object(), self.plan, self.proposals)
        with self.assertRaises(tx.TransactionError):
            tx.rollback(object(), self.plan, approved_digest=self.digest)

    def test_unsafe_paths_lock_and_stale_inputs(self):
        unsafe = tx.MemoryWorkspace({"app/compose.yaml": b"old"}, unsafe_paths=("app",))
        with self.assertRaisesRegex(tx.TransactionError, "unsafe"):
            tx.execute(unsafe, self.plan, self.proposals)
        self.workspace.compare_replace("app/compose.yaml", tx.fingerprint(b"old"), b"outside")
        with self.assertRaisesRegex(tx.TransactionError, "stale"):
            tx.execute(self.workspace, self.plan, self.proposals, apply=True, approved_digest=self.digest)
        with self.assertRaises(tx.TransactionError):
            self.workspace.compare_replace("app/compose.yaml", tx.fingerprint(b"old"), b"overwrite")
        with self.workspace.locked("demo"):
            with self.assertRaisesRegex(tx.TransactionError, "already active"):
                with self.workspace.locked("demo"):
                    pass

    def test_partial_failure_and_recovery(self):
        real = self.workspace.compare_replace
        def fail_second(path, expected, content):
            if path == "app/overlay.yml":
                raise tx.TransactionError("synthetic failure")
            return real(path, expected, content)
        with patch.object(self.workspace, "compare_replace", side_effect=fail_second):
            with self.assertRaisesRegex(tx.TransactionError, "restored original"):
                tx.execute(self.workspace, self.plan, self.proposals, apply=True, approved_digest=self.digest)
        self.assertEqual(self.workspace.read("app/compose.yaml"), b"old")
        self.assertIsNotNone(self.workspace.backup("demo", self.digest))

    def test_refuse_unsafe_rollback_and_tampered_backup(self):
        tx.execute(self.workspace, self.plan, self.proposals, apply=True, approved_digest=self.digest)
        record = self.workspace.backup("demo", self.digest)
        with patch.object(self.workspace, "backup", return_value=replace(record, project="other")):
            with self.assertRaisesRegex(tx.TransactionError, "identity mismatch"):
                tx.rollback(self.workspace, self.plan, approved_digest=self.digest)
        with patch.object(self.workspace, "backup", return_value=replace(record, entries=(
                replace(record.entries[0], content=b"tamper"), record.entries[1]))):
            with self.assertRaisesRegex(tx.TransactionError, "verification failed"):
                tx.rollback(self.workspace, self.plan, approved_digest=self.digest)
        self.workspace.compare_replace("app/overlay.yml", tx.fingerprint(b"overlay"), b"outside")
        with self.assertRaisesRegex(tx.TransactionError, "outside transaction"):
            tx.rollback(self.workspace, self.plan, approved_digest=self.digest)
        self.assertEqual(self.workspace.read("app/compose.yaml"), b"new")

    def test_failed_rollback_retains_record(self):
        real = self.workspace.compare_replace
        def fail_with_outside_change(path, expected, content):
            if path == "app/overlay.yml":
                real("app/compose.yaml", tx.fingerprint(b"new"), b"outside")
                raise tx.TransactionError("synthetic failure")
            return real(path, expected, content)
        with patch.object(self.workspace, "compare_replace", side_effect=fail_with_outside_change):
            with self.assertRaisesRegex(tx.TransactionError, "manual recovery required"):
                tx.execute(self.workspace, self.plan, self.proposals, apply=True, approved_digest=self.digest)
        self.assertEqual(self.workspace.read("app/compose.yaml"), b"outside")
        self.assertIsNotNone(self.workspace.backup("demo", self.digest))


class SafeConfigReadTests(unittest.TestCase):
    def test_actual_disposable_config_tree(self):
        with tempfile.TemporaryDirectory(prefix="hotpot-test-") as directory:
            root = Path(directory)
            (root / "conf").mkdir()
            real = root / "conf/config.yml"
            real.write_bytes(b"data")
            real.chmod(0o600)
            self.assertEqual(tx.read_config(str(root), "conf/config.yml"), b"data")
            self.assertIsNone(tx.read_config(str(root), "conf/missing.yml"))
            (root / "link").symlink_to(root / "conf", target_is_directory=True)
            (root / "conf/symlink.yml").symlink_to(real)
            for path in ("link/config.yml", "conf/symlink.yml", "missing-parent/config.yml"):
                with self.subTest(path=path), self.assertRaises(tx.TransactionError):
                    tx.read_config(str(root), path)
            with self.assertRaises(tx.TransactionError):
                tx.read_config(str(root / "link"), "config.yml")
            os.link(real, root / "conf/hardlink.yml")
            with self.assertRaises(tx.TransactionError):
                tx.read_config(str(root), "conf/config.yml")
            (root / "conf/hardlink.yml").unlink()
            real.chmod(0o666)
            with self.assertRaises(tx.TransactionError):
                tx.read_config(str(root), "conf/config.yml")
            real.chmod(0o600)
            with patch.object(tx, "MAX_FILE_BYTES", 1), self.assertRaises(tx.TransactionError):
                tx.read_config(str(root), "conf/config.yml")
        for root in ("/", "relative", "/tmp/../other"):
            with self.assertRaises(tx.TransactionError):
                tx.read_config(root, "config.yml")

    def test_mocked_read_and_fail_closed(self):
        from types import SimpleNamespace
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=os.geteuid(),
                               st_ino=42, st_dev=3, st_size=4, st_mtime_ns=1, st_ctime_ns=2)
        with patch.object(tx.os, "open", side_effect=[10, 11, 12]) as opened, patch.object(
                tx.os, "close"), patch.object(tx.os, "fstat", return_value=info), patch.object(
                tx.os, "fdopen", return_value=io.BytesIO(b"data")):
            self.assertEqual(tx.read_config("/base", "file.yaml"), b"data")
            self.assertTrue(all(call.args[1] & os.O_NOFOLLOW for call in opened.call_args_list))
        for overrides in ({"st_nlink": 2}, {"st_mode": stat.S_IFREG | 0o666}):
            with patch.object(tx.os, "open", side_effect=[10, 11, 12]), patch.object(
                    tx.os, "close"), patch.object(tx.os, "fstat", return_value=SimpleNamespace(**{
                        **vars(info), **overrides})):
                with self.assertRaises(tx.TransactionError):
                    tx.read_config("/base", "file.yaml")
        for failure, expected in ((FileNotFoundError(), None), (OSError(), "failed")):
            with patch.object(tx.os, "open", side_effect=[10, 11, failure]), patch.object(tx.os, "close"):
                if expected is None:
                    self.assertIsNone(tx.read_config("/base", "file.yaml"))
                else:
                    with self.assertRaisesRegex(tx.TransactionError, expected):
                        tx.read_config("/base", "file.yaml")
        for root in ("/", "relative", "/base/../other"):
            with self.assertRaises(tx.TransactionError):
                tx.read_config(root, "file.yaml")
        with patch.object(tx, "os", SimpleNamespace()), self.assertRaisesRegex(tx.TransactionError, "unavailable"):
            tx.read_config("/base", "file.yaml")
        with patch.object(tx.os, "open", side_effect=OSError()), self.assertRaises(tx.TransactionError):
            tx.read_config("/base", "file.yaml")

    def test_read_rejects_mutation(self):
        open_file = io.BytesIO(b"data")
        from types import SimpleNamespace
        original = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=os.geteuid(),
                                   st_ino=42, st_dev=3, st_size=4, st_mtime_ns=1, st_ctime_ns=2)
        changed = SimpleNamespace(**{**vars(original), "st_mtime_ns": 5})
        with patch.object(tx.os, "open", side_effect=[10, 11, 12]), patch.object(
                tx.os, "close"), patch.object(tx.os, "fstat", side_effect=[original, changed]), patch.object(
                tx.os, "fdopen", return_value=open_file):
            with self.assertRaisesRegex(tx.TransactionError, "changed while reading"):
                tx.read_config("/base", "file.yaml")


if __name__ == "__main__":
    unittest.main()
