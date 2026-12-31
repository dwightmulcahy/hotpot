from contextlib import contextmanager, nullcontext
import io
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from hotpot.management_broker import (
    Artifact, Broker, Enrollment, Peer, Refused, SignedApproval, canonical, issue_approval,
)
from hotpot import management_journal as journal

KEY = b"k" * 32
ENTRY = Enrollment("example", (1, 2), ("app",), ("apply",), (1000,), (0,))
ARTIFACT = Artifact("example", "apply", "a" * 64, "b" * 64, "c" * 64, ("app",), False, True)
PEER = Peer(1000)
APPROVER = Peer(0)
NONCE = "d" * 32


def request(nonce=NONCE):
    return canonical({"schema": 1, "project": "example", "action": "apply", "plan_digest": "a" * 64,
                      "artifact_digest": "b" * 64, "services": ["app"], "nonce": nonce})


def approval(nonce=NONCE):
    return issue_approval(KEY, request(nonce), ENTRY, ARTIFACT, PEER, APPROVER, 100, 200,
                          maintenance=True, public_exposure=False, disruptive=True)


def info(mode=stat.S_IFREG | 0o600, uid=0, links=1, inode=2):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links,
                           st_dev=1, st_ino=inode, st_size=4, st_ctime_ns=1, st_mtime_ns=1)


class JournalTest(unittest.TestCase):
    @contextmanager
    def mock_store(self):
        data = {"journal.lock": b""}
        def publish(fd, name, value):
            if name in data:
                raise FileExistsError
            data[name] = value
        with patch.object(journal, "_locked", side_effect=lambda *args, **kwargs: nullcontext(1)), patch.object(journal, "_identity", return_value=[1, 2]), patch.object(journal, "_entries", side_effect=lambda _: list(data)), patch.object(journal, "_read", side_effect=lambda fd, name: data.get(name)), patch.object(journal, "_publish", side_effect=publish):
            yield data

    def test_durable_replay_across_reopen_and_clock(self):
        with self.mock_store() as data:
            with self.assertRaises(Refused):
                journal.DurableApprovals("/private")
            journal.initialize_journal("/private")
            with self.assertRaises(Refused):
                journal.initialize_journal("/private")
            first = journal.DurableApprovals("/private")
            first.add(NONCE, approval())
            with self.assertRaises(FileExistsError):
                first.add(NONCE, approval())
            broker = Broker([ENTRY], [ARTIFACT], KEY, first, enabled=True)
            self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 150)["status"], "authorized-rehearsal-only")
            second = journal.DurableApprovals("/private")
            broker = Broker([ENTRY], [ARTIFACT], KEY, second, enabled=True)
            self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 151)["status"], "refused")
            with self.assertRaises(Refused):
                second.add(NONCE, approval())
            future = "e" * 32
            second.add(future, approval(future))
            self.assertEqual(broker.authorize(request(future), PEER, "c" * 64, 200)["status"], "refused")
            third = journal.DurableApprovals("/private")
            broker = Broker([ENTRY], [ARTIFACT], KEY, third, enabled=True)
            self.assertEqual(broker.authorize(request(future), PEER, "c" * 64, 199)["status"], "refused")
            self.assertIn("consumed-" + NONCE + ".json", data)

    def test_fail_closed_state_and_publish_failure(self):
        with self.mock_store() as data:
            journal.initialize_journal("/private")
            store = journal.DurableApprovals("/private")
            store.add(NONCE, approval())
            broker = Broker([ENTRY], [ARTIFACT], KEY, store, enabled=True)
            self.assertEqual(broker.authorize(request("e" * 32), PEER, "c" * 64, 150)["status"], "refused")
            for unexpected, value in ((".pending-abc", b"x"), ("clock-00000000000000000151.json", b"bad"),
                                      ("clock-00000000000000000000.json", canonical({"time": 0}))):
                data[unexpected] = value
                self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 151)["status"], "refused")
                del data[unexpected]
            with patch.object(journal, "_publish", side_effect=OSError):
                self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 151)["status"], "refused")
            data["identity.json"] = b"bad"
            self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 152)["status"], "refused")
        for nonce in ("../bad", None):
            with self.assertRaises(Refused):
                journal._nonce(nonce)
        with self.mock_store():
            journal.initialize_journal("/private")
            store = journal.DurableApprovals("/private")
            for now in (0, True, 10**20):
                with self.assertRaises(Refused):
                    store.consume(NONCE, now, lambda _: None)

    def test_approval_encoding(self):
        encoded = journal._encode(approval())
        self.assertEqual(journal._decode(encoded), approval())
        for value in (None, SignedApproval(b"", "a" * 64), SignedApproval(b"abc", "x"),
                      SignedApproval(b"\xff", "a" * 64)):
            with self.assertRaises(Refused):
                journal._encode(value)
        for data in (b"", b"[]", b'{"body":1,"signature":"x"}', encoded + b" "):
            with self.assertRaises(Refused):
                journal._decode(data)

    def test_private_lock_and_directory_entries(self):
        with patch.object(journal.os, "geteuid", return_value=1), self.assertRaises(Refused):
            journal._root()
        with patch.object(journal.os, "geteuid", return_value=0), patch.object(journal, "_open_state_dir", return_value=1), patch.object(journal.os, "open", return_value=2) as opened, patch.object(journal.os, "fstat", return_value=info()), patch.object(journal.os, "close") as close, patch.object(journal.fcntl, "flock") as lock:
            for create in (False, True):
                with journal._locked("/private", create=create) as fd:
                    self.assertEqual(fd, 1)
                    self.assertEqual(bool(opened.call_args.args[1] & os.O_CREAT), create)
                    self.assertTrue(opened.call_args.args[1] & os.O_NOFOLLOW)
                self.assertEqual(close.call_args.args, (1,))
                self.assertEqual(lock.call_args.args, (2, journal.fcntl.LOCK_UN))
        entries = MagicMock()
        entries.__enter__.return_value = [SimpleNamespace(name="a"), SimpleNamespace(name="b")]
        with patch.object(journal.os, "scandir", return_value=entries):
            self.assertEqual(journal._entries(1), ["a", "b"])
            with patch.object(journal, "_MAX_ENTRIES", 1), self.assertRaises(Refused):
                journal._entries(1)
        with patch.object(journal.os, "fstat", return_value=info()):
            self.assertEqual(journal._identity(1), [1, 2])

    def test_bounded_private_reads(self):
        with patch.object(journal.os, "open", side_effect=FileNotFoundError):
            self.assertIsNone(journal._read(1, "absent"))
        for data, current, uid in ((b"data", info(), 0), (b"x" * (journal._LIMIT + 1), info(), 0),
                                   (b"data", info(inode=3), 0), (b"data", info(), 1)):
            with patch.object(journal.os, "open", return_value=2) as opened, patch.object(journal.os, "fstat", return_value=info(uid=uid)), patch.object(journal.os, "stat", return_value=current), patch.object(journal.os, "fdopen", return_value=io.BytesIO(data)), patch.object(journal.os, "close"):
                if data == b"data" and current.st_ino == 2 and uid == 0:
                    self.assertEqual(journal._read(1, "record"), data)
                    self.assertTrue(opened.call_args.args[1] & os.O_NOFOLLOW)
                else:
                    with self.assertRaises(ValueError):
                        journal._read(1, "record")

    def test_no_overwrite_publication(self):
        with self.assertRaises(Refused):
            journal._publish(1, "record", b"x" * (journal._LIMIT + 1))
        with patch.object(journal, "_entries", return_value=["x"]), patch.object(journal, "_MAX_ENTRIES", 1), self.assertRaises(Refused):
            journal._publish(1, "record", b"data")
        for failure in (None, "open", "link"):
            stream = MagicMock()
            stream.__enter__.return_value = stream
            with patch.object(journal, "_entries", return_value=[]), patch.object(journal.os, "open", return_value=2, side_effect=FileExistsError if failure == "open" else None), patch.object(journal.os, "fstat", return_value=info()), patch.object(journal.os, "fdopen", return_value=stream), patch.object(journal.os, "close"), patch.object(journal.os, "fsync") as sync, patch.object(journal.os, "link", side_effect=FileExistsError if failure == "link" else None) as link, patch.object(journal.os, "unlink") as unlink:
                if failure:
                    with self.assertRaises(FileExistsError):
                        journal._publish(1, "record", b"data")
                    if failure == "open":
                        unlink.assert_not_called()
                else:
                    journal._publish(1, "record", b"data")
                    stream.write.assert_called_once_with(b"data")
                    self.assertEqual(link.call_args.args[1], "record")
                    self.assertEqual(sync.call_args_list[-1].args, (1,))

    @unittest.skipIf(os.getenv("HOTPOT_NO_LOCAL_FS_TEST") == "1", "read-only local executor")
    def test_disposable_real_filesystem(self):
        # Exercise actual atomic link/fsync, lock and restart behavior as the CI
        # user inside a disposable directory; root trust checks are separately mocked.
        with tempfile.TemporaryDirectory() as temp:
            def private(metadata):
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600:
                    raise ValueError("unsafe fixture file")
            with patch.object(journal, "_root"), patch.object(journal, "_open_state_dir", side_effect=lambda path: os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)), patch.object(journal, "_private_file", side_effect=private):
                journal.initialize_journal(temp)
                store = journal.DurableApprovals(temp)
                store.add(NONCE, approval())
                broker = Broker([ENTRY], [ARTIFACT], KEY, store, enabled=True)
                self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 150)["status"], "authorized-rehearsal-only")
                self.assertTrue(Path(temp, "consumed-" + NONCE + ".json").is_file())
                reopened = journal.DurableApprovals(temp)
                broker = Broker([ENTRY], [ARTIFACT], KEY, reopened, enabled=True)
                self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 151)["status"], "refused")
                Path(temp, ".pending-fixture").touch()
                self.assertEqual(broker.authorize(request(), PEER, "c" * 64, 152)["status"], "refused")
