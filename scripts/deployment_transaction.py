"""Offline deployment plan and file transaction foundation.

The included adapter is intentionally memory-only: no Docker or host mutation.
A future host adapter must implement atomic hash-checked operations and a
private durable backup store before it may be used for real deployment.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import threading

MAX_FILES = 32
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
SHA256 = re.compile(r"[a-f0-9]{64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class TransactionError(RuntimeError):
    pass


def safe_relative(path):
    if not isinstance(path, str) or len(path) > 512:
        raise TransactionError("invalid relative configuration path")
    parts = path.split("/")
    if not all(PART.fullmatch(part) for part in parts):
        raise TransactionError("invalid relative configuration path")
    if PurePosixPath(path).suffix not in (".yaml", ".yml", ".toml", ".json"):
        raise TransactionError("unsupported configuration file type")
    return path


def _project(project):
    if not isinstance(project, str) or not PROJECT.fullmatch(project):
        raise TransactionError("invalid project")
    return project


def fingerprint(content):
    if content is None:
        return None
    if not isinstance(content, bytes) or len(content) > MAX_FILE_BYTES:
        raise TransactionError("invalid or oversized file")
    return hashlib.sha256(content).hexdigest()


def _canonical(files, *, allow_missing):
    if not isinstance(files, dict) or len(files) > MAX_FILES:
        raise TransactionError("invalid file map")
    total = 0
    result = {}
    for path, data in files.items():
        path = safe_relative(path)
        fingerprint(data)
        if data is None and not allow_missing:
            raise TransactionError("deletion is not a planned operation")
        total += len(data) if data is not None else 0
        if total > MAX_TOTAL_BYTES:
            raise TransactionError("file map size limit")
        result[path] = data
    return result


def _digest(body):
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def make_plan(project, originals, proposals):
    """Return only file references and hashes, never original/proposed contents."""
    project = _project(project)
    originals = _canonical(originals, allow_missing=True)
    proposals = _canonical(proposals, allow_missing=False)
    if originals.keys() != proposals.keys():
        raise TransactionError("proposal/original paths differ")
    changes = [
        {"path": path, "before_sha256": fingerprint(originals[path]),
         "after_sha256": fingerprint(proposals[path])}
        for path in sorted(proposals) if originals[path] != proposals[path]
    ]
    body = {"schema": 1, "project": project, "changes": changes}
    return {**body, "plan_digest": _digest(body)}


def _hash(value, *, allow_none=False):
    if value is None and allow_none:
        return
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise TransactionError("invalid fingerprint")


def validate_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {"schema", "project", "changes", "plan_digest"}:
        raise TransactionError("invalid deployment plan")
    if type(plan["schema"]) is not int or plan["schema"] != 1:
        raise TransactionError("unsupported plan schema")
    _project(plan["project"])
    changes = plan["changes"]
    if not isinstance(changes, list) or len(changes) > MAX_FILES:
        raise TransactionError("invalid changes")
    paths = []
    for change in changes:
        if not isinstance(change, dict) or set(change) != {"path", "before_sha256", "after_sha256"}:
            raise TransactionError("invalid change")
        paths.append(safe_relative(change["path"]))
        _hash(change["before_sha256"], allow_none=True)
        _hash(change["after_sha256"])
        if change["before_sha256"] == change["after_sha256"]:
            raise TransactionError("unchanged file in plan")
    if paths != sorted(set(paths)):
        raise TransactionError("duplicate or unordered path")
    _hash(plan["plan_digest"])
    body = {key: value for key, value in plan.items() if key != "plan_digest"}
    if _digest(body) != plan["plan_digest"]:
        raise TransactionError("plan digest mismatch")
    return plan


def read_config(root, path):
    """Read one owned regular file by directory fd, without following symlinks.

    This read-only helper is not a host mutation adapter. The root must be an
    explicit normalized absolute path with no symlink ancestors.
    """
    path = safe_relative(path)
    if not isinstance(root, str) or not root.startswith("/") or root == "/":
        raise TransactionError("invalid config root")
    components = root[1:].split("/")
    if not all(PART.fullmatch(part) for part in components):
        raise TransactionError("invalid config root")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise TransactionError("safe path operations unavailable")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        directory = os.open("/", directory_flags)
    except OSError as exc:
        raise TransactionError("safe configuration root open failed") from exc
    try:
        for part in [*components, *path.split("/")[:-1]]:
            next_dir = os.open(part, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = next_dir
        try:
            fd = os.open(path.split("/")[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise TransactionError("configuration must be an owned regular unlinked file")
            if info.st_mode & 0o022:
                raise TransactionError("writable shared configuration refused")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(MAX_FILE_BYTES + 1)
            fingerprint(data)
            after = os.fstat(fd)
            if (info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                    after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns, after.st_ctime_ns
            ):
                raise TransactionError("configuration changed while reading")
            return data
        finally:
            os.close(fd)
    except OSError as exc:
        raise TransactionError("safe configuration read failed") from exc
    finally:
        os.close(directory)


@dataclass(frozen=True)
class BackupEntry:
    path: str
    before_sha256: str | None
    after_sha256: str
    content: bytes | None = field(repr=False)


@dataclass(frozen=True)
class BackupRecord:
    project: str
    plan_digest: str
    entries: tuple[BackupEntry, ...]


class MemoryWorkspace:
    """Disposable rehearsal adapter. No filesystem or process operations."""

    def __init__(self, files=None, unsafe_paths=()):
        self._files = _canonical(files or {}, allow_missing=False)
        self._unsafe = set(unsafe_paths)
        self._backups = {}
        self._locks = {}
        self._guard = threading.Lock()

    def _safe(self, path):
        safe_relative(path)
        if any(path == blocked or path.startswith(blocked + "/") for blocked in self._unsafe):
            raise TransactionError("unsafe file or ancestor")
        return path

    @contextmanager
    def locked(self, project):
        project = _project(project)
        with self._guard:
            lock = self._locks.setdefault(project, threading.Lock())
        if not lock.acquire(blocking=False):
            raise TransactionError("project transaction already active")
        try:
            yield
        finally:
            lock.release()

    def read(self, path):
        with self._guard:
            return self._files.get(self._safe(path))

    def compare_replace(self, path, expected, content):
        """Atomic compare-and-replace contract for a future durable adapter."""
        path = self._safe(path)
        fingerprint(content)
        with self._guard:
            if fingerprint(self._files.get(path)) != expected:
                raise TransactionError("stale file content")
            if content is None:
                self._files.pop(path, None)
            else:
                self._files[path] = content

    def save_backup(self, record):
        key = record.project, record.plan_digest
        with self._guard:
            if key in self._backups:
                raise TransactionError("backup record already exists")
            self._backups[key] = record

    def backup(self, project, digest):
        try:
            with self._guard:
                return self._backups[(project, digest)]
        except KeyError as exc:
            raise TransactionError("backup record unavailable") from exc


def _proposals(plan, proposals):
    proposals = _canonical(proposals, allow_missing=False)
    hashes = {item["path"]: item["after_sha256"] for item in plan["changes"]}
    if {path: fingerprint(data) for path, data in proposals.items()} != hashes:
        raise TransactionError("proposed files do not match plan")
    return proposals


def _snapshot(workspace, plan):
    entries = []
    for change in plan["changes"]:
        path = change["path"]
        data = workspace.read(path)
        if fingerprint(data) != change["before_sha256"]:
            raise TransactionError("stale original file")
        entries.append(BackupEntry(path, change["before_sha256"], change["after_sha256"], data))
    _canonical({entry.path: entry.content for entry in entries}, allow_missing=True)
    return BackupRecord(plan["project"], plan["plan_digest"], tuple(entries))


def _verify_backup(record, plan):
    if not isinstance(record, BackupRecord) or record.project != plan["project"] or record.plan_digest != plan["plan_digest"]:
        raise TransactionError("backup identity mismatch")
    expected = [(item["path"], item["before_sha256"], item["after_sha256"]) for item in plan["changes"]]
    actual = [(entry.path, entry.before_sha256, entry.after_sha256) for entry in record.entries]
    if actual != expected or any(fingerprint(entry.content) != entry.before_sha256 for entry in record.entries):
        raise TransactionError("backup verification failed")


def _restore(workspace, record):
    # Preflight the entire restore; never overwrite a third-party change.
    pending = []
    for entry in record.entries:
        current = fingerprint(workspace.read(entry.path))
        if current == entry.before_sha256:
            continue
        if current != entry.after_sha256:
            raise TransactionError("rollback refused: file changed outside transaction")
        pending.append(entry)
    for entry in reversed(pending):
        workspace.compare_replace(entry.path, entry.after_sha256, entry.content)


def _approval(plan, approved_digest):
    if approved_digest != plan["plan_digest"]:
        raise TransactionError("explicit matching plan approval required")


def execute(workspace, plan, proposals, *, apply=False, approved_digest=None):
    """Dry-run by default; apply only to the explicitly disposable adapter."""
    if type(apply) is not bool or type(workspace) is not MemoryWorkspace:
        raise TransactionError("only disposable memory rehearsal is supported")
    validate_plan(plan)
    proposals = _proposals(plan, proposals)
    if not apply:
        _snapshot(workspace, plan)
        return {"status": "rehearsed", "plan_digest": plan["plan_digest"]}
    _approval(plan, approved_digest)
    with workspace.locked(plan["project"]):
        record = _snapshot(workspace, plan)
        workspace.save_backup(record)
        try:
            for entry in record.entries:
                workspace.compare_replace(entry.path, entry.before_sha256, proposals[entry.path])
        except TransactionError as exc:
            try:
                _restore(workspace, record)
            except TransactionError as recovery:
                raise TransactionError("apply failed; backup retained; manual recovery required") from recovery
            raise TransactionError("apply failed; restored original files") from exc
    return {"status": "applied-in-memory", "plan_digest": plan["plan_digest"]}


def rollback(workspace, plan, *, approved_digest):
    """Explicit rehearsal rollback; never deletes existing unrelated data."""
    if type(workspace) is not MemoryWorkspace:
        raise TransactionError("only disposable memory rehearsal is supported")
    validate_plan(plan)
    _approval(plan, approved_digest)
    with workspace.locked(plan["project"]):
        record = workspace.backup(plan["project"], plan["plan_digest"])
        _verify_backup(record, plan)
        _restore(workspace, record)
    return {"status": "restored-in-memory", "plan_digest": plan["plan_digest"]}
