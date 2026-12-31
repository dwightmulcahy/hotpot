"""Root-local crash-durable approval consumption journal (offline broker only)."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import secrets

from hotpot.firewall_host import _open_state_dir, _private_file
from hotpot.management_broker import Refused, SignedApproval, canonical

_NONCE = re.compile(r"[a-f0-9]{32}")
_HASH = re.compile(r"[a-f0-9]{64}")
_TIME = re.compile(r"clock-([0-9]{20})\.json")
_APPROVAL = re.compile(r"(?:approval|consumed)-[a-f0-9]{32}\.json")
_LIMIT = 12288
_MAX_ENTRIES = 4096
_MAX_TIME = 10**20 - 1


def _root():
    if os.geteuid() != 0:
        raise Refused("root-local approval store required")


def _identity(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def _read(fd, name):
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(handle)
        _private_file(before)
        with os.fdopen(handle, "rb", closefd=False) as stream:
            data = stream.read(_LIMIT + 1)
        after = os.fstat(handle)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        stamp = lambda item: (item.st_dev, item.st_ino, item.st_size,
                              item.st_ctime_ns, item.st_mtime_ns)
        if len(data) > _LIMIT or stamp(before) != stamp(after) or stamp(after) != stamp(current):
            raise Refused("approval journal changed or oversized")
        return data
    finally:
        os.close(handle)


def _publish(fd, name, data):
    """Publish a new immutable record; never overwrite or unlink existing state."""
    if len(data) > _LIMIT:
        raise Refused("approval journal item exceeds bound")
    if len(_entries(fd)) >= _MAX_ENTRIES:
        raise Refused("approval journal requires operator maintenance")
    temporary = ".pending-" + secrets.token_hex(16)
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=fd)
    try:
        _private_file(os.fstat(handle))
        with os.fdopen(handle, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(handle)
        os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.close(handle)
        os.unlink(temporary, dir_fd=fd)
        os.fsync(fd)


@contextmanager
def _locked(directory, create=False):
    _root()
    fd = _open_state_dir(directory)
    try:
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        if create:
            flags |= os.O_CREAT
        lock = os.open("journal.lock", flags, 0o600, dir_fd=fd)
        try:
            _private_file(os.fstat(lock))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                yield fd
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            os.close(lock)
    finally:
        os.close(fd)


def _entries(fd):
    names = []
    with os.scandir(fd) as entries:
        for entry in entries:
            names.append(entry.name)
            if len(names) > _MAX_ENTRIES:
                raise Refused("approval journal requires operator maintenance")
    return names


def initialize_journal(directory):
    """Explicitly provision an empty private directory; never reset an existing store.

    Operator must use a unique approval key for each new store; no auto-bootstrap.
    """
    with _locked(directory, create=True) as fd:
        if set(_entries(fd)) != {"journal.lock"}:
            raise Refused("approval journal is not empty")
        _publish(fd, "identity.json", canonical({"schema": 1, "root": _identity(fd)}))


def _clock(fd):
    names = _entries(fd)
    if _read(fd, "identity.json") != canonical({"schema": 1, "root": _identity(fd)}):
        raise Refused("approval journal identity missing or changed")
    maximum = 0
    for name in names:
        if name in ("identity.json", "journal.lock"):
            continue
        match = _TIME.fullmatch(name)
        if match:
            stamp = int(match[1])
            if stamp <= 0 or _read(fd, name) != canonical({"time": stamp}):
                raise Refused("invalid persistent clock evidence")
            maximum = max(maximum, stamp)
        elif not _APPROVAL.fullmatch(name):
            # Interrupted publication is not silently forgotten.
            raise Refused("unexpected journal entry; inspect before any authorization")
    return maximum


def _nonce(value):
    if not isinstance(value, str) or not _NONCE.fullmatch(value):
        raise Refused("invalid approval nonce")
    return value


def _encode(approval):
    if (not isinstance(approval, SignedApproval) or not isinstance(approval.body, bytes)
            or not 1 <= len(approval.body) <= 8192 or not isinstance(approval.signature, str)
            or not _HASH.fullmatch(approval.signature)):
        raise Refused("invalid signed approval")
    try:
        body = approval.body.decode("ascii")
    except UnicodeError:
        raise Refused("invalid approval encoding") from None
    return canonical({"body": body, "signature": approval.signature})


def _decode(data):
    try:
        value = json.loads(data)
        if not isinstance(value, dict) or set(value) != {"body", "signature"} or not isinstance(value["body"], str):
            raise ValueError
        result = SignedApproval(value["body"].encode("ascii"), value["signature"])
        if _encode(result) != data:
            raise ValueError
        return result
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise Refused("invalid persisted approval") from None


class DurableApprovals:
    """Root-private journal with serialized verify/consume and durable replay state.

    No dispatch, IPC or privilege operation. Missing/corrupt storage refuses.
    """

    def __init__(self, directory):
        self.directory = directory
        with _locked(directory) as fd:
            _clock(fd)

    def add(self, nonce, approval):
        nonce = _nonce(nonce)
        data = _encode(approval)
        with _locked(self.directory) as fd:
            _clock(fd)
            if _read(fd, "consumed-" + nonce + ".json") is not None:
                raise Refused("approval already consumed")
            _publish(fd, "approval-" + nonce + ".json", data)

    def consume(self, nonce, now, verify):
        nonce = _nonce(nonce)
        if type(now) is not int or not 1 <= now <= _MAX_TIME:
            raise Refused("untrusted clock evidence")
        with _locked(self.directory) as fd:
            previous = _clock(fd)
            if now < previous:
                raise Refused("clock regression")
            if now > previous:
                _publish(fd, f"clock-{now:020d}.json", canonical({"time": now}))
            if _read(fd, "consumed-" + nonce + ".json") is not None:
                raise Refused("approval already consumed")
            data = _read(fd, "approval-" + nonce + ".json")
            if data is None:
                raise Refused("approval unavailable")
            verify(_decode(data))
            # This must survive restart before an authorization receipt is returned.
            marker = canonical({"schema": 1, "nonce": nonce, "time": now,
                                "approval_sha256": hashlib.sha256(data).hexdigest()})
            _publish(fd, "consumed-" + nonce + ".json", marker)
            return True
