"""Operator-side, read-only firewall capture and durable review records.

No restore command is exposed by this module. It cannot mutate a firewall.
"""
import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time

from hotpot.firewall_policy import Policy
from hotpot.firewall_snapshot import detect_backend, parse_snapshot, review_plan
from hotpot.firewall_transaction import approval_digest

_MAX = 2_000_000
_STATE_MAX = 4_000_000
_ID = re.compile(r"[0-9a-f]{64}")
_COMMANDS = {
    "iptables": ("--version",), "ip6tables": ("--version",),
    "iptables-save": ("-c", "-t", "filter"), "ip6tables-save": ("-c", "-t", "filter"),
}


def _trusted_metadata(info, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("untrusted executable or directory metadata")


def _trusted_executable(command):
    # Only fixed system names; never allow PATH lookup or a caller-supplied path.
    path = Path("/usr/sbin") / command
    for parent in reversed(path.parents):
        _trusted_metadata(parent.lstat(), True)
    # The conventional Debian/Ubuntu alternatives symlink is allowed only if its
    # eventual target is a fixed xtables multicall binary in the trusted directory.
    target = path.resolve(strict=True)
    if target not in (path, Path("/usr/sbin/xtables-legacy-multi"),
                      Path("/usr/sbin/xtables-nft-multi")):
        raise ValueError("unsupported system iptables executable")
    if path.is_symlink() and path.lstat().st_uid != 0:
        raise ValueError("untrusted system executable link")
    info = target.lstat()
    _trusted_metadata(info, False)
    if not info.st_mode & 0o111:
        raise ValueError("system executable is not executable")
    return path, target


def _bounded_process(argv, executable):
    """Capture bounded stdout; stderr is discarded and no shell is involved."""
    deadline = time.monotonic() + 10
    with subprocess.Popen(argv, executable=executable, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}, close_fds=True) as proc:
        data = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError("firewall capture timed out")
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > _MAX:
                        raise ValueError("firewall capture exceeds bound")
            if proc.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise ValueError("firewall command failed")
            return data.decode("utf-8", errors="strict")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


class ReadOnlyRunner:
    """Allow only version and single-filter-table capture commands."""

    def __init__(self):
        self._targets = {}

    def __call__(self, argv):
        if not argv or argv[0] not in _COMMANDS or tuple(argv[1:]) != _COMMANDS[argv[0]]:
            raise ValueError("unsupported firewall read command")
        path, target = _trusted_executable(argv[0])
        family_command = argv[0].removesuffix("-save")
        if str(target) not in ("/usr/sbin/xtables-legacy-multi", "/usr/sbin/xtables-nft-multi"):
            raise ValueError("read adapter requires a verified xtables multicall pair")
        if argv[0].endswith("-save"):
            if self._targets.get(family_command) != str(target):
                raise ValueError("version and save backends do not match")
            return _bounded_process((str(path), *argv[1:]), str(target))
        self._targets.pop(family_command, None)
        result = _bounded_process((str(path), *argv[1:]), str(target))
        expected = "iptables-nft" if str(target).endswith("nft-multi") else "iptables-legacy"
        if detect_backend(result) != expected:
            raise ValueError("version and executable backend do not match")
        self._targets[family_command] = str(target)
        return result


def capture_record(run, family, policies, previous_policies=None):
    """Build a canonical review document from raw read-only filter evidence."""
    if family not in (4, 6):
        raise ValueError("unsupported family")
    command = "iptables" if family == 4 else "ip6tables"
    version = run((command, "--version"))
    detect_backend(version)
    text = run((command + "-save", "-c", "-t", "filter"))
    record = {"schema": 1, "family": family, "version": version.strip(), "snapshot": text,
              "policies": [asdict(p) for p in policies],
              "previous": [asdict(p) for p in previous_policies] if previous_policies is not None else None}
    validate_record(record)
    return record


def _policies(values):
    if not isinstance(values, list):
        raise ValueError("policy list required")
    keys = {"backend", "backend_port", "listener", "listener_port",
            "lan_interface", "lan_cidrs", "worker_bridge"}
    result = []
    for value in values:
        if not isinstance(value, dict) or set(value) != keys:
            raise ValueError("invalid policy record")
        if not all(isinstance(value[k], str) for k in ("backend", "listener", "lan_interface")) or (
            value["worker_bridge"] is not None and not isinstance(value["worker_bridge"], str)
        ):
            raise ValueError("invalid address or interface record")
        if not isinstance(value["lan_cidrs"], (list, tuple)) or not all(
            isinstance(cidr, str) for cidr in value["lan_cidrs"]
        ):
            raise ValueError("invalid CIDR record")
        result.append(Policy(**{**value, "lan_cidrs": tuple(value["lan_cidrs"])}))
    return tuple(result)


def validate_record(record):
    if not isinstance(record, dict) or set(record) != {
        "schema", "family", "version", "snapshot", "policies", "previous"
    } or type(record["schema"]) is not int or record["schema"] != 1:
        raise ValueError("invalid firewall record schema")
    if type(record["family"]) is not int or record["family"] not in (4, 6):
        raise ValueError("invalid firewall family")
    if not isinstance(record["version"], str) or not isinstance(record["snapshot"], str):
        raise ValueError("invalid firewall evidence")
    prefix = "iptables " if record["family"] == 4 else "ip6tables "
    if not record["version"].startswith(prefix):
        raise ValueError("version and family mismatch")
    snapshot = parse_snapshot(record["snapshot"], record["family"], detect_backend(record["version"]))
    policies = _policies(record["policies"])
    previous = _policies(record["previous"]) if record["previous"] is not None else None
    transaction = review_plan(snapshot, policies, previous)
    return snapshot, transaction, (policies, previous)


def encode_record(record):
    validate_record(record)
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    if len(payload) > _STATE_MAX:
        raise ValueError("review record exceeds bound")
    return hashlib.sha256(payload).hexdigest(), payload


def _private_file(info):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or (
        stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("unsafe review record metadata")


def _open_state_dir(path):
    """Require a preprovisioned root-owned 0700 directory; no symlinks."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError("state directory must be an absolute private path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        _trusted_metadata(os.fstat(fd), True)
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            _trusted_metadata(os.fstat(fd), True)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise ValueError("state directory must be mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def save_record(directory, record):
    """Atomically publish an immutable content-addressed record, never overwrite."""
    if os.geteuid() != 0:
        raise PermissionError("root operator required")
    identifier, payload = encode_record(record)
    fd = _open_state_dir(directory)
    temp = ".pending-" + os.urandom(16).hex()
    created = False
    try:
        handle = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=fd)
        created = True
        try:
            _private_file(os.fstat(handle))
            with os.fdopen(handle, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(handle)
        finally:
            os.close(handle)
        try:
            os.link(temp, identifier + ".json", src_dir_fd=fd, dst_dir_fd=fd,
                    follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=fd)
            created = False
        os.fsync(fd)
    except BaseException:
        # Clean only our exclusive temporary name; never remove a published record.
        if created:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass
        raise
    finally:
        os.close(fd)
    return identifier


def load_record(directory, identifier):
    if os.geteuid() != 0:
        raise PermissionError("root operator required")
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ValueError("invalid review record id")
    fd = _open_state_dir(directory)
    try:
        handle = os.open(identifier + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=fd)
        try:
            _private_file(os.fstat(handle))
            with os.fdopen(handle, "rb", closefd=False) as stream:
                payload = stream.read(_STATE_MAX + 1)
        finally:
            os.close(handle)
    finally:
        os.close(fd)
    if len(payload) > _STATE_MAX or hashlib.sha256(payload).hexdigest() != identifier:
        raise ValueError("review record hash mismatch")
    value = json.loads(payload)
    if encode_record(value) != (identifier, payload):
        raise ValueError("review record is not canonical")
    return value


def reconciliation_review(record, run):
    """Capture fresh read-only evidence and return a new digest or an unchanged result.

    Never apply automatically; drift/collision errors propagate for operator review.
    """
    old_snapshot, old_plan, (policies, previous) = validate_record(record)
    fresh = capture_record(run, old_snapshot.family, policies, previous)
    _, plan, _ = validate_record(fresh)
    return {"unchanged": old_plan == plan, "approval_digest": approval_digest(plan),
            "record": fresh}

def main(argv=None, run=None, stdin=None, stdout=None, stderr=None):
    """Read-only operator CLI; --save explicitly persists a review, never applies it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="/var/lib/hotpot-firewall")
    parser.add_argument("--save", action="store_true", help="persist the reviewed snapshot")
    sub = parser.add_subparsers(dest="command", required=True)
    review = sub.add_parser("review", help="read policy JSON on stdin and capture current filter evidence")
    review.add_argument("--family", type=int, choices=(4, 6), required=True)
    reconcile = sub.add_parser("reconcile", help="re-review a saved record against fresh evidence")
    reconcile.add_argument("identifier")
    args = parser.parse_args(argv)
    run = ReadOnlyRunner() if run is None else run
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        if os.geteuid() != 0:
            raise PermissionError("root operator required")
        if args.command == "review":
            raw = stdin.read(_STATE_MAX + 1)
            if len(raw) > _STATE_MAX:
                raise ValueError("policy input exceeds bound")
            values = json.loads(raw)
            if not isinstance(values, dict) or set(values) != {"policies", "previous"}:
                raise ValueError("policy input must contain policies and previous")
            policies = _policies(values["policies"])
            previous = _policies(values["previous"]) if values["previous"] is not None else None
            record = capture_record(run, args.family, policies, previous)
            _, plan, _ = validate_record(record)
            summary = {"approval_digest": approval_digest(plan)}
        else:
            result = reconciliation_review(load_record(args.state_dir, args.identifier), run)
            record = result["record"]
            summary = {key: result[key] for key in ("unchanged", "approval_digest")}
        identifier, _ = encode_record(record)
        summary["record_id"] = identifier
        if args.save:
            save_record(args.state_dir, record)
        summary["saved"] = args.save
        print(json.dumps(summary, sort_keys=True), file=stdout)
        return 0
    except (ValueError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        # Never reveal imported policy values, raw rules or host path metadata.
        print("Firewall review refused; verify trusted inputs and local host support.", file=stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
