import json
import os
import socket
import stat
import struct
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from hotpot.management_broker import Artifact, Broker, Enrollment, MemoryApprovals, Peer, Refused, canonical, issue_approval
from hotpot.management_journal import DurableApprovals
from hotpot import management_ipc as ipc

KEY = b"k" * 32
NONCE = "d" * 32
UID = os.getuid()
OTHER = UID + 1 if UID != 2**32 - 2 else UID - 1
ENTRY = Enrollment("example", (1, 2), ("app",), ("apply",), (UID,), (OTHER,))
ARTIFACT = Artifact("example", "apply", "a" * 64, "b" * 64, "c" * 64, ("app",), False, True)


def request(**changes):
    return canonical({"schema": 1, "project": "example", "action": "apply",
                      "plan_digest": "a" * 64, "artifact_digest": "b" * 64,
                      "services": ["app"], "nonce": NONCE, **changes})


def make_broker(enabled=True):
    store = MemoryApprovals()
    store.add(NONCE, issue_approval(KEY, request(), ENTRY, ARTIFACT, Peer(UID), Peer(OTHER),
                                   100, 200, maintenance=True, public_exposure=False, disruptive=True))
    return Broker([ENTRY], [ARTIFACT], KEY, store, enabled=enabled)


def framed(raw):
    return struct.pack("!I", len(raw)) + raw


def meta(mode, uid=0, gid=2000, inode=2):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid, st_dev=1, st_ino=inode)


class IPCTest(unittest.TestCase):
    def exchange(self, broker, payload, allowed=(UID,), enabled=True, observe=None):
        client, server = socket.socketpair()
        outcomes = []
        errors = []
        def run():
            try:
                with server:
                    outcomes.append(ipc.handle_peer(server, broker,
                                    (lambda artifact: "c" * 64) if observe is None else observe,
                                    allowed, enabled=enabled, clock=lambda: 150))
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=run)
        worker.start()
        try:
            with client:
                client.settimeout(2)
                try:
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                except (BrokenPipeError, OSError):
                    pass
                try:
                    header = client.recv(4)
                    while header and len(header) < 4:
                        header += client.recv(4 - len(header))
                    if not header:
                        result = None
                    else:
                        count = struct.unpack("!I", header)[0]
                        body = b""
                        while len(body) < count:
                            chunk = client.recv(count - len(body))
                            if not chunk:
                                break
                            body += chunk
                        result = json.loads(body)
                except ConnectionResetError:
                    result = None
        finally:
            worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        return result, outcomes[0]

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "requires Linux local peer credentials")
    def test_actual_local_peer_and_replay(self):
        broker = make_broker()
        seen = []
        def observe(artifact):
            seen.append(artifact)
            return "c" * 64
        result, outcome = self.exchange(broker, framed(request()), observe=observe)
        self.assertEqual(result, {"status": "authorized-rehearsal-only", "execution": False})
        self.assertEqual(result, outcome)
        self.assertEqual(seen, [ARTIFACT])
        result, outcome = self.exchange(broker, framed(request()))
        self.assertEqual(outcome["status"], "refused")
        self.assertEqual(result, outcome)

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "requires Linux local peer credentials")
    def test_disabled_unauthorized_and_malformed(self):
        broker = make_broker()
        def forbidden(_):
            self.fail("untrusted request triggered observation")
        result, outcome = self.exchange(broker, framed(request()), enabled=False, observe=forbidden)
        self.assertEqual(outcome["status"], "disabled")
        result, outcome = self.exchange(make_broker(enabled=False), framed(request()), observe=forbidden)
        self.assertEqual(outcome["status"], "disabled")
        result, outcome = self.exchange(broker, framed(request()), allowed=(OTHER,), observe=forbidden)
        self.assertEqual(outcome["status"], "refused")
        for payload in (b"", b"\x00", struct.pack("!I", 8193), struct.pack("!I", 1), framed(request()) + b"x",
                        framed(request(project="other")), framed(request(services=["app", "worker"])),
                        framed(request(root="/tmp")), framed(b"bad")):
            with self.subTest(payload=payload[:20]):
                result, outcome = self.exchange(broker, payload, observe=forbidden)
                self.assertEqual(outcome["status"], "refused")

    def test_peer_validation(self):
        for allowed in ([], (), (2, 1), (True,), (1, 1), (2**32,)):
            with self.assertRaises(Refused):
                ipc._allowed(allowed)
        conn = MagicMock()
        conn.family = socket.AF_INET
        with self.assertRaises(Refused):
            ipc._peer(conn, (UID,))
        conn.family = socket.AF_UNIX
        conn.getsockopt.return_value = socket.SOCK_DGRAM
        with self.assertRaises(Refused):
            ipc._peer(conn, (UID,))
        if hasattr(socket, "SO_PEERCRED"):
            for raw in (b"bad", struct.pack("iII", 0, UID, 0), struct.pack("iII", 1, OTHER, 0)):
                conn.getsockopt.side_effect = [socket.SOCK_STREAM, raw]
                with patch.object(ipc.os, "uname", return_value=SimpleNamespace(sysname="Linux")), self.assertRaises(Refused):
                    ipc._peer(conn, (UID,))

    def test_deadline_and_redacted_send(self):
        with self.assertRaises(TimeoutError):
            ipc._remaining(ipc.time.monotonic() - 1)
        conn = MagicMock()
        ipc._send(conn, {"secret": "value"}, ipc.time.monotonic() + 2)
        data = conn.sendall.call_args.args[0]
        self.assertEqual(json.loads(data[4:]), {"status": "refused", "execution": False})
        if hasattr(socket, "SO_PEERCRED"):
            client, server = socket.socketpair()
            with client, server, patch.object(ipc, "_IO_SECONDS", 0.02):
                outcome = ipc.handle_peer(server, make_broker(), lambda _: "c" * 64, (UID,), enabled=True)
                self.assertEqual(outcome["status"], "refused")

    def test_fixed_parent_permissions(self):
        for group, uid in ((0, 0), (2000, 1), (True, 0)):
            with patch.object(ipc.os, "geteuid", return_value=uid), self.assertRaises(Refused):
                ipc._parent(group)
        directory = meta(stat.S_IFDIR | 0o755)
        final = meta(stat.S_IFDIR | 0o710)
        with patch.object(ipc.os, "geteuid", return_value=0), patch.object(ipc.os, "open", side_effect=[1, 2, 3]) as opened, patch.object(ipc.os, "fstat", side_effect=[directory, directory, final]), patch.object(ipc.os, "listxattr", return_value=[]), patch.object(ipc.os, "close") as close:
            self.assertEqual(ipc._parent(2000), 3)
            self.assertEqual([c.args[0] for c in opened.call_args_list], ["/", "run", "hotpot-management"])
            self.assertEqual([c.args[0] for c in close.call_args_list], [1, 2])
        for metadata in ([meta(stat.S_IFDIR | 0o777)], [directory, meta(stat.S_IFDIR | 0o777)],
                         [directory, directory, meta(stat.S_IFDIR | 0o755)],
                         [directory, directory, meta(stat.S_IFDIR | 0o710, gid=999)]):
            with patch.object(ipc.os, "geteuid", return_value=0), patch.object(ipc.os, "open", side_effect=[1, 2, 3]), patch.object(ipc.os, "fstat", side_effect=metadata), patch.object(ipc.os, "close"), self.assertRaises(Refused):
                ipc._parent(2000)
        with patch.object(ipc.os, "geteuid", return_value=0), patch.object(ipc.os, "open", side_effect=[1, 2, 3]), patch.object(ipc.os, "fstat", side_effect=[directory, directory, final]), patch.object(ipc.os, "listxattr", return_value=["system.posix_acl_default"]), patch.object(ipc.os, "close"), self.assertRaises(Refused):
            ipc._parent(2000)
        with patch.object(ipc.os, "stat", return_value=meta(stat.S_IFREG | 0o600)), self.assertRaises(Refused):
            ipc._socket_identity(1)
        with patch.object(ipc.os, "stat", return_value=meta(stat.S_IFSOCK | 0o660)):
            self.assertEqual(ipc._socket_identity(1).st_ino, 2)

    def test_one_shot_listener_contract(self):
        self.assertEqual(ipc.serve_once(None, None, (), 0), {"status": "disabled", "execution": False})
        with self.assertRaises(Refused):
            ipc.serve_once(make_broker(), None, (UID,), 2000, enabled=True)
        if not hasattr(socket, "SO_PEERCRED"):
            return
        broker = Broker([ENTRY], [ARTIFACT], KEY, object.__new__(DurableApprovals), enabled=True)
        with patch.object(ipc.os, "uname", return_value=SimpleNamespace(sysname="Linux", release="5.10-qnap")), self.assertRaises(Refused):
            ipc.serve_once(broker, None, (UID,), 2000, enabled=True)
        for case in ("ok", "existing", "permission", "replaced"):
            listener = MagicMock()
            listener.__enter__.return_value = listener
            conn = MagicMock()
            conn.__enter__.return_value = conn
            listener.accept.return_value = (conn, None)
            before = meta(stat.S_IFSOCK | 0o777)
            after = meta(stat.S_IFSOCK | (0o666 if case == "permission" else 0o660))
            cleanup = meta(stat.S_IFSOCK | 0o660, inode=3 if case == "replaced" else 2)
            expected = {"status": "authorized-rehearsal-only", "execution": False}
            with patch.object(ipc.os, "uname", return_value=SimpleNamespace(sysname="Linux", release="6.8")), patch.object(ipc, "_parent", return_value=1), patch.object(ipc.os, "stat", side_effect=None if case == "existing" else FileNotFoundError), patch.object(ipc.socket, "socket", return_value=listener), patch.object(ipc, "_socket_identity", side_effect=[before, after, cleanup]), patch.object(ipc.os, "chown"), patch.object(ipc.os, "chmod") as chmod, patch.object(ipc.os, "unlink") as unlink, patch.object(ipc.os, "close"), patch.object(ipc, "handle_peer", return_value=expected) as handler:
                if case == "ok":
                    self.assertEqual(ipc.serve_once(broker, None, (UID,), 2000, enabled=True), expected)
                    listener.bind.assert_called_once_with("/run/hotpot-management/agent.sock")
                    chmod.assert_called_once_with("agent.sock", 0o660, dir_fd=1)
                    handler.assert_called_once()
                    unlink.assert_called_once_with("agent.sock", dir_fd=1)
                else:
                    with self.assertRaises(Refused):
                        ipc.serve_once(broker, None, (UID,), 2000, enabled=True)
                    if case in ("existing", "replaced"):
                        unlink.assert_not_called()
