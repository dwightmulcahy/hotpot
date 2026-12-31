"""Disabled-by-default, one-shot local IPC for offline broker decisions only."""
import os
import socket
import stat
import struct
import time

from hotpot.management_broker import Broker, Peer, Refused, canonical, parse_request
from hotpot.management_journal import DurableApprovals

_SOCKET_DIRECTORY = "/run/hotpot-management"
_SOCKET_NAME = "agent.sock"
_SOCKET_PATH = _SOCKET_DIRECTORY + "/" + _SOCKET_NAME
_MAX_FRAME = 8192
_IO_SECONDS = 3
_ACCEPT_SECONDS = 5
_REFUSED = {"status": "refused", "execution": False}
_DISABLED = {"status": "disabled", "execution": False}


def _remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("local IPC deadline exceeded")
    return value


def _allowed(values):
    if not isinstance(values, tuple) or not 1 <= len(values) <= 16:
        raise Refused("invalid local requester scope")
    if (any(type(value) is not int or not 0 <= value < 2**32 - 1 for value in values)
            or tuple(sorted(set(values))) != values):
        raise Refused("invalid local requester scope")
    return values


def _peer(conn, allowed_uids):
    allowed_uids = _allowed(allowed_uids)
    if (conn.family != socket.AF_UNIX or conn.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
            or not hasattr(socket, "SO_PEERCRED") or os.uname().sysname != "Linux"):
        raise Refused("verified Linux local stream peer required")
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    if len(raw) != struct.calcsize("iII"):
        raise Refused("invalid local peer credentials")
    pid, uid, _gid = struct.unpack("iII", raw)
    if pid <= 0 or uid not in allowed_uids:
        raise Refused("local peer not allowed")
    return Peer(uid)


def _read_exact(conn, count, deadline):
    data = bytearray()
    while len(data) < count:
        conn.settimeout(_remaining(deadline))
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise Refused("truncated local request")
        data.extend(chunk)
    return bytes(data)


def _frame(conn, deadline):
    size = struct.unpack("!I", _read_exact(conn, 4, deadline))[0]
    if not 1 <= size <= _MAX_FRAME:
        raise Refused("invalid local request frame length")
    raw = _read_exact(conn, size, deadline)
    # Exactly one request per accepted connection. Client half-closes writes.
    conn.settimeout(_remaining(deadline))
    if conn.recv(1):
        raise Refused("unexpected additional local request data")
    return raw


def _send(conn, result, deadline):
    if result not in (_REFUSED, _DISABLED, {"status": "authorized-rehearsal-only", "execution": False}):
        result = _REFUSED
    raw = canonical(result)
    conn.settimeout(_remaining(deadline))
    conn.sendall(struct.pack("!I", len(raw)) + raw)


def handle_peer(conn, broker, observe, allowed_uids, *, enabled=False, clock=time.time):
    """Handle one bounded authenticated local request; no actual action dispatched.

    observe receives only a server-enrolled immutable artifact and must be a
    trusted bounded read-only adapter. No caller-selected path or command.
    """
    deadline = time.monotonic() + _IO_SECONDS
    result = _DISABLED
    try:
        if enabled is True and type(broker) is Broker and broker.enabled is True:
            peer = _peer(conn, allowed_uids)
            raw = _frame(conn, deadline)
            request = parse_request(raw)
            enrollment = broker.enrollments[request.project]
            artifact = broker.artifacts[(request.project, request.action,
                                         request.plan_digest, request.artifact_digest)]
            if peer.uid not in enrollment.requesters or request.services != artifact.services:
                raise Refused("request outside enrolled scope")
            observed = observe(artifact)
            _remaining(deadline)
            result = broker.authorize(raw, peer, observed, int(clock()))
    except (Refused, ValueError, TypeError, OSError, KeyError, RuntimeError, OverflowError):
        result = _REFUSED
    try:
        _send(conn, result, deadline)
    except (OSError, ValueError):
        # No retry on timeout or broken connection; an approval may be consumed.
        pass
    return result


def _parent(group):
    """Fixed root-owned directory with only explicit requester-group traversal."""
    if type(group) is not int or not 1 <= group < 2**32 - 1 or os.geteuid() != 0:
        raise Refused("explicit local root and requester group required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        root = os.fstat(fd)
        if root.st_uid != 0 or root.st_mode & 0o022:
            raise Refused("untrusted socket ancestor")
        for part in ("run", "hotpot-management"):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise Refused("untrusted socket directory")
        if (info.st_gid != group or stat.S_IMODE(info.st_mode) != 0o710
                or any(name.startswith("system.posix_acl_") for name in os.listxattr(fd))):
            raise Refused("socket directory must be root-owned mode 0710 with approved group")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _socket_identity(fd):
    info = os.stat(_SOCKET_NAME, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
        raise Refused("untrusted socket inode")
    return info


def serve_once(broker, observe, allowed_uids, group, *, enabled=False):
    """Explicit one-shot local listener, never enabled by default.

    Requires an already configured durable broker (still execution=false).
    No startup/service integration, remote socket, automatic retry or dispatch.
    """
    if enabled is not True:
        return _DISABLED.copy()
    if (type(broker) is not Broker or broker.enabled is not True or
            type(broker.approvals) is not DurableApprovals or not hasattr(socket, "SO_PEERCRED")):
        raise Refused("durable enabled local-only broker required")
    kernel = os.uname()
    if kernel.sysname != "Linux" or "qnap" in kernel.release.lower():
        raise Refused("durable enabled local-only broker required")
    _allowed(allowed_uids)
    fd = _parent(group)
    bound = None
    try:
        # Never delete an existing path; stale or unexpected socket is operator recovery.
        try:
            os.stat(_SOCKET_NAME, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("socket path already exists")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(_SOCKET_PATH)
            info = _socket_identity(fd)
            bound = (info.st_dev, info.st_ino)
            os.chown(_SOCKET_NAME, 0, group, dir_fd=fd, follow_symlinks=False)
            # The root-only writable directory excludes unprivileged replacement.
            # Verify the socket inode before and after chmod; never accept links.
            os.chmod(_SOCKET_NAME, 0o660, dir_fd=fd)
            info = _socket_identity(fd)
            if (info.st_dev, info.st_ino) != bound or info.st_gid != group or stat.S_IMODE(info.st_mode) != 0o660:
                raise Refused("socket permission or identity verification failed")
            listener.listen(1)
            listener.settimeout(_ACCEPT_SECONDS)
            conn, _ = listener.accept()
            with conn:
                return handle_peer(conn, broker, observe, allowed_uids, enabled=True)
    finally:
        try:
            if bound is not None:
                info = _socket_identity(fd)
                if (info.st_dev, info.st_ino) != bound:
                    raise Refused("socket identity changed; manual cleanup required")
                os.unlink(_SOCKET_NAME, dir_fd=fd)
        finally:
            os.close(fd)
