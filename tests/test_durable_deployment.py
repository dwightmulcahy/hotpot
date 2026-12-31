"""Disposable filesystem tests; never operate on a real configuration root."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import durable_deployment as d
from scripts.deployment_transaction import make_plan, TransactionError


class DurableDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "app").mkdir(mode=0o700)
        self.old = self.root / "app" / "compose.yaml"
        self.old.write_bytes(b"old")
        self.old.chmod(0o640)
        self.new = self.root / "registry.toml"
        self.proposals = {"app/compose.yaml": b"new", "registry.toml": b"registry"}
        self.plan = make_plan("test", {"app/compose.yaml": b"old", "registry.toml": None},
                              self.proposals)

    def review(self, action="apply"):
        return d.review(str(self.root), self.plan, action=action)

    def apply(self, approval=None):
        return d.apply(str(self.root), self.plan, self.proposals,
                       approved_digest=approval or self.review(), exclusive_maintenance=True)

    def rollback(self):
        return d.rollback(str(self.root), self.plan, approved_digest=self.review("rollback"),
                          exclusive_maintenance=True)

    def test_apply_restore_and_private_backup(self):
        approval = self.review()
        self.assertFalse((self.root / d.PRIVATE).exists())
        self.assertEqual(self.apply(approval)["status"], "files-applied")
        self.assertEqual(self.old.read_bytes(), b"new")
        self.assertEqual(self.new.read_bytes(), b"registry")
        self.assertEqual(self.old.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.new.stat().st_mode & 0o777, 0o600)
        state = self.root / d.PRIVATE
        backup = state / (self.plan["plan_digest"] + ".json")
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.rollback()["status"], "files-restored")
        self.assertEqual(self.old.read_bytes(), b"old")
        self.assertFalse(self.new.exists())
        self.rollback()
        with self.assertRaises(TransactionError):
            self.apply(approval)  # immutable backup cannot be overwritten

    def test_approval_stale_and_interference(self):
        with self.assertRaises(TransactionError):
            self.review("bad")
        with self.assertRaises(TransactionError):
            self.apply("bad")
        with self.assertRaises(TransactionError):
            d.apply(str(self.root), self.plan, self.proposals, approved_digest=self.review())
        with self.assertRaises(TransactionError):
            d.rollback(str(self.root), self.plan, approved_digest=self.review("rollback"))
        with self.assertRaises(TransactionError):
            d.rollback(str(self.root), self.plan, approved_digest="bad", exclusive_maintenance=True)
        approval = self.review()
        self.old.write_bytes(b"changed")
        with self.assertRaises(TransactionError):
            self.apply(approval)
        self.old.write_bytes(b"old")
        self.apply(approval)
        self.new.write_bytes(b"changed")
        with self.assertRaises(TransactionError):
            self.rollback()
        self.assertEqual(self.old.read_bytes(), b"new")
        self.assertEqual(self.new.read_bytes(), b"changed")

    def test_unsafe_paths_and_state(self):
        for root in ("relative", "/", str(self.root) + "/..", str(self.root / "missing")):
            with self.assertRaises(TransactionError):
                d.review(root, self.plan)
        self.old.chmod(0o666)
        with self.assertRaises(TransactionError):
            self.review()
        self.old.chmod(0o640)
        link = self.root / "link"
        os.link(self.old, link)
        with self.assertRaises(TransactionError):
            self.review()
        link.unlink()
        self.old.unlink()
        self.old.symlink_to(self.root / "other")
        with self.assertRaises(TransactionError):
            self.review()
        self.old.unlink()
        self.old.write_bytes(b"old")
        self.old.chmod(0o640)
        (self.root / "app").chmod(0o777)
        with self.assertRaises(TransactionError):
            self.review()
        (self.root / "app").chmod(0o700)
        self.root.chmod(0o777)
        with self.assertRaises(TransactionError):
            self.review()
        self.root.chmod(0o700)
        state = self.root / d.PRIVATE
        state.mkdir(mode=0o755)
        with self.assertRaises(TransactionError):
            self.apply()
        state.chmod(0o700)
        (state / "lock").symlink_to(self.old)
        with self.assertRaises(TransactionError):
            self.apply()
        (state / "lock").unlink()
        (state / "lock").write_bytes(b"bad")
        (state / "lock").chmod(0o644)
        with self.assertRaises(TransactionError):
            self.apply()

    def test_recovery(self):
        original = d._atomic
        def fail_new(fd, name, *args, **kwargs):
            if name == "registry.toml":
                raise OSError("sensitive diagnostic")
            return original(fd, name, *args, **kwargs)
        with patch.object(d, "_atomic", side_effect=fail_new):
            with self.assertRaisesRegex(TransactionError, "originals restored"):
                self.apply()
        self.assertEqual(self.old.read_bytes(), b"old")
        self.assertFalse(self.new.exists())
        self.rollback()

    def test_backup_validation_and_manual_recovery(self):
        with self.assertRaises(TransactionError):
            self.rollback()
        real = d._atomic
        def fail(fd, name, *args, **kwargs):
            if name == "registry.toml":
                self.old.write_bytes(b"drift")
                raise OSError
            return real(fd, name, *args, **kwargs)
        with patch.object(d, "_atomic", side_effect=fail):
            with self.assertRaisesRegex(TransactionError, "manual recovery"):
                self.apply()
        backup = self.root / d.PRIVATE / (self.plan["plan_digest"] + ".json")
        record = json.loads(backup.read_bytes())
        for corrupt in ({}, {**record, "root": [0, 0]}, {**record, "entries": []},
                        {**record, "entries": [{**record["entries"][0], "mode": 0o777},
                                              record["entries"][1]]}):
            backup.write_text(json.dumps(corrupt))
            with self.assertRaisesRegex(TransactionError, "invalid backup"):
                self.rollback()

    def test_atomic_and_limits(self):
        with d._directory(str(self.root)) as fd:
            with self.assertRaises(TransactionError):
                d._atomic(fd, "missing.json", b"data", 0o600, absent=False,
                          expected=(b"not present", 0o600))
            with d._locked(fd):
                with self.assertRaises(OSError):
                    with d._locked(fd):
                        pass
            with patch.object(d, "MAX_TOTAL_BYTES", 1):
                with self.assertRaises(TransactionError):
                    d._snapshot(fd, self.plan)
            with d._parent(fd, "app/compose.yaml") as (parent, name):
                with self.assertRaises(TransactionError):
                    d._read(parent, name, 1)
                with patch.object(os, "stat", return_value=os.stat(self.new) if self.new.exists()
                                  else os.stat(self.root)):
                    with self.assertRaises(TransactionError):
                        d._read(parent, name, 100)
