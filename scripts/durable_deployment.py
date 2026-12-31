"""Explicit root-local durable config transactions; no Docker or external commands."""
from contextlib import contextmanager
import base64
import fcntl
import hashlib
import json
import os
import secrets
import stat

from scripts.deployment_transaction import (
    MAX_FILE_BYTES, MAX_TOTAL_BYTES, PART, TransactionError, fingerprint,
    safe_relative, validate_plan, _proposals,
)

FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
PRIVATE = ".hotpot-transactions"
BACKUP_LIMIT = MAX_TOTAL_BYTES * 2


@contextmanager
def _directory(root):
    if not isinstance(root, str) or not root.startswith("/") or not all(
            PART.fullmatch(p) for p in root[1:].split("/")):
        raise TransactionError("invalid approved root")
    fd = os.open("/", FLAGS)
    try:
        for pos, part in enumerate(root[1:].split("/")):
            child = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            ancestor = pos < len(root[1:].split("/")) - 1
            if info.st_uid not in (0, os.geteuid()) or (
                    info.st_mode & 0o022 and not (
                        ancestor and info.st_uid == 0 and info.st_mode & stat.S_ISVTX)):
                raise TransactionError("unsafe configuration root")
        if os.fstat(fd).st_uid != os.geteuid():
            raise TransactionError("configuration root not owned")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _parent(root_fd, path):
    pieces = safe_relative(path).split("/")
    fd = os.dup(root_fd)
    try:
        for part in pieces[:-1]:
            child = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise TransactionError("unsafe configuration directory")
        yield fd, pieces[-1]
    finally:
        os.close(fd)


def _read(fd, name, limit, private=False):
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None, None
    try:
        info = os.fstat(handle)
        mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or info.st_gid != os.getegid() or
                mode not in ((0o600,) if private else (0o600, 0o640, 0o644)) or
                os.listxattr(handle)):
            raise TransactionError("unsafe configuration or backup file")
        with os.fdopen(handle, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        after = os.fstat(handle)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns, s.st_mtime_ns)
        if len(data) > limit or stamp(info) != stamp(after) or stamp(after) != stamp(current):
            raise TransactionError("file changed or exceeds limit")
        return data, mode
    finally:
        os.close(handle)


def _snapshot(root_fd, plan):
    result = []
    total = 0
    for item in plan["changes"]:
        with _parent(root_fd, item["path"]) as (fd, name):
            data, mode = _read(fd, name, MAX_FILE_BYTES)
        if fingerprint(data) != item["before_sha256"]:
            raise TransactionError("stale original file")
        total += len(data or b"")
        if total > MAX_TOTAL_BYTES:
            raise TransactionError("backup exceeds limit")
        result.append({"path": item["path"], "mode": mode,
                       "content": None if data is None else base64.b64encode(data).decode("ascii")})
    return result


def _identity(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def _approval(fd, plan, action):
    material = json.dumps([action, _identity(fd), plan["plan_digest"]],
                          separators=(",", ":")).encode()
    return hashlib.sha256(material).hexdigest()


def _atomic(fd, name, content, mode, *, absent, expected=None):
    temporary = ".hotpot-" + secrets.token_hex(16)
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb", closefd=False) as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(handle, mode)
            os.fsync(handle)
        if absent:
            os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        else:
            if _read(fd, name, MAX_FILE_BYTES) != expected:
                raise TransactionError("stale file before replacement")
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(handle)
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass
        os.fsync(fd)


@contextmanager
def _locked(root_fd):
    try:
        os.mkdir(PRIVATE, 0o700, dir_fd=root_fd)
        os.fsync(root_fd)
    except FileExistsError:
        pass
    state = os.open(PRIVATE, FLAGS, dir_fd=root_fd)
    try:
        info = os.fstat(state)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise TransactionError("unsafe backup directory")
        lock = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=state)
        try:
            info = os.fstat(lock)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
                raise TransactionError("unsafe workspace lock")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield state
        finally:
            os.close(lock)
    finally:
        os.close(state)


def _record(fd, plan, entries):
    return json.dumps({"root": _identity(fd), "plan": plan, "entries": entries},
                      sort_keys=True, separators=(",", ":")).encode()


def _load(fd, state, plan):
    raw, _ = _read(state, plan["plan_digest"] + ".json", BACKUP_LIMIT, private=True)
    if raw is None:
        raise TransactionError("backup unavailable")
    try:
        record = json.loads(raw)
        if record["root"] != _identity(fd) or record["plan"] != plan:
            raise ValueError
        entries = record["entries"]
        if len(entries) != len(plan["changes"]):
            raise ValueError
        for item, entry in zip(plan["changes"], entries):
            original = entry["content"]
            data = None if original is None else base64.b64decode(original, validate=True)
            if (entry["path"] != item["path"] or fingerprint(data) != item["before_sha256"] or
                    entry["mode"] not in ((None,) if data is None else (0o600, 0o640, 0o644))):
                raise ValueError
        return entries
    except (KeyError, TypeError, ValueError):
        raise TransactionError("invalid backup record") from None


def _restore(fd, plan, entries):
    pending = []
    for item, entry in zip(plan["changes"], entries):
        original = entry["content"]
        data = None if original is None else base64.b64decode(original, validate=True)
        with _parent(fd, item["path"]) as (parent, name):
            current = _read(parent, name, MAX_FILE_BYTES)
        if current == (data, entry["mode"]):
            continue
        if (fingerprint(current[0]) != item["after_sha256"] or
                current[1] != (entry["mode"] or 0o600)):
            raise TransactionError("rollback refused: file drift")
        pending.append((item["path"], current, data, entry["mode"]))
    for path, current, data, mode in reversed(pending):
        with _parent(fd, path) as (parent, name):
            if data is None:
                if _read(parent, name, MAX_FILE_BYTES) != current:
                    raise TransactionError("rollback refused: file drift")
                os.unlink(name, dir_fd=parent)
                os.fsync(parent)
            else:
                _atomic(parent, name, data, mode, absent=False, expected=current)


def review(root, plan, *, action="apply"):
    """Read-only approval digest binding the exact root inode and operation."""
    validate_plan(plan)
    if action not in ("apply", "rollback"):
        raise TransactionError("invalid review action")
    try:
        with _directory(root) as fd:
            if action == "apply":
                _snapshot(fd, plan)
            return _approval(fd, plan, action)
    except OSError:
        raise TransactionError("safe configuration review failed") from None


def apply(root, plan, proposals, *, approved_digest, exclusive_maintenance=False):
    """Mutate only the explicitly reviewed, exclusive-maintenance configuration root."""
    validate_plan(plan)
    proposals = _proposals(plan, proposals)
    if exclusive_maintenance is not True:
        raise TransactionError("exclusive maintenance confirmation required")
    try:
        with _directory(root) as fd:
            if approved_digest != _approval(fd, plan, "apply"):
                raise TransactionError("matching root and plan approval required")
            with _locked(fd) as state:
                entries = _snapshot(fd, plan)
                _atomic(state, plan["plan_digest"] + ".json", _record(fd, plan, entries),
                        0o600, absent=True)
                if _load(fd, state, plan) != entries:
                    raise TransactionError("backup readback mismatch")
                try:
                    for item, entry in zip(plan["changes"], entries):
                        path = item["path"]
                        with _parent(fd, path) as (parent, name):
                            current = _read(parent, name, MAX_FILE_BYTES)
                            if (fingerprint(current[0]) != item["before_sha256"] or
                                    current[1] != entry["mode"]):
                                raise TransactionError("stale original file")
                            _atomic(parent, name, proposals[path], entry["mode"] or 0o600,
                                    absent=current[0] is None, expected=current)
                            if _read(parent, name, MAX_FILE_BYTES) != (proposals[path], entry["mode"] or 0o600):
                                raise TransactionError("replacement postcondition failed")
                except (OSError, TransactionError):
                    try:
                        _restore(fd, plan, entries)
                    except (OSError, TransactionError):
                        raise TransactionError("apply failed; manual recovery required") from None
                    raise TransactionError("apply failed; originals restored") from None
    except OSError:
        raise TransactionError("safe configuration transaction failed") from None
    return {"status": "files-applied", "plan_digest": plan["plan_digest"]}


def rollback(root, plan, *, approved_digest, exclusive_maintenance=False):
    validate_plan(plan)
    if exclusive_maintenance is not True:
        raise TransactionError("exclusive maintenance confirmation required")
    try:
        with _directory(root) as fd:
            if approved_digest != _approval(fd, plan, "rollback"):
                raise TransactionError("matching rollback approval required")
            with _locked(fd) as state:
                _restore(fd, plan, _load(fd, state, plan))
    except OSError:
        raise TransactionError("safe rollback failed; backup retained") from None
    return {"status": "files-restored", "plan_digest": plan["plan_digest"]}
