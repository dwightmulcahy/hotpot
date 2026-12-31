"""Explicit root-local firewall apply/rollback for verified standard xtables pairs.

No scheduling, daemon, Docker access, or implicit approval.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
import subprocess
import sys

from hotpot.firewall_host import (
    ReadOnlyRunner, _open_state_dir, _private_file, _trusted_executable, load_record, validate_record,
)
from hotpot.firewall_snapshot import capture_snapshot
from hotpot.firewall_transaction import (
    RecoveryRequired, TransactionError, apply_review, approval_digest, rollback_review,
)

_MAX_DELTA = 2_000_000
_LOCK_DIR = "/run/hotpot-firewall"


def _supported_kernel():
    info = os.uname()
    if info.sysname != "Linux" or "qnap" in info.release.lower():
        raise ValueError("unsupported host kernel; physical backend acceptance required")


@contextmanager
def family_lock(family):
    """Serialize participating Hotpot processes via private persistent lock file."""
    if os.geteuid() != 0 or family not in (4, 6):
        raise PermissionError("root and supported family required")
    fd = _open_state_dir(_LOCK_DIR)
    try:
        lock = os.open(f"family-{family}.lock",
                       os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=fd)
        try:
            _private_file(os.fstat(lock))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            os.close(lock)
    finally:
        os.close(fd)


class RestoreRunner:
    """Internal runner accepts only transaction engine's fixed restore arguments."""

    def __init__(self, reader, family):
        if family not in (4, 6):
            raise ValueError("unsupported family")
        self.reader = reader
        self.command = "iptables" if family == 4 else "ip6tables"

    def __call__(self, argv, delta):
        command = self.command + "-restore"
        base = (command, "--noflush", "--wait", "5")
        if tuple(argv) not in (base, (*base, "--test")):
            raise ValueError("unsupported restore command")
        # Only the compiler/transaction engine supplies delta; never pass user-supplied
        # commands or raw imported restore scripts to this internal adapter.
        if not isinstance(delta, str) or len(delta) > _MAX_DELTA or "\x00" in delta:
            raise ValueError("invalid restore delta")
        payload = delta.encode("ascii", errors="strict")
        path, target = _trusted_executable(command)
        expected = self.reader._targets.get(self.command)
        if expected is None or expected != str(target):
            raise ValueError("restore and captured backend do not match")
        subprocess.run((str(path), *argv[1:]), executable=str(target), input=payload,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=15, close_fds=True,
                       env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})


def execute(directory, identifier, action, approval, maintenance_confirmed):
    """Apply or roll back an immutable local review; root invocation is authorization.

    This requires the operator's explicit external-maintenance declaration.
    The local lock cannot exclude Docker or administrator processes that do
    not honor that declaration; no kernel compare-and-swap is available here.
    """
    if os.geteuid() != 0:
        raise PermissionError("root operator required")
    if maintenance_confirmed is not True or action not in ("apply", "rollback"):
        raise ValueError("explicit maintenance confirmation and action required")
    _supported_kernel()
    record = load_record(directory, identifier)
    before, plan, (policies, previous) = validate_record(record)
    if approval != approval_digest(plan, action):
        raise ValueError("approval digest must match local reviewed operation")
    reader = ReadOnlyRunner()
    restore = RestoreRunner(reader, before.family)
    def capture():
        return capture_snapshot(reader, before.family)
    lock = family_lock(before.family)
    if action == "apply":
        apply_review(plan, approval, policies, previous, capture, restore, lock)
    else:
        rollback_review(plan, approval, policies, previous, before, capture, restore, lock)


def main(argv=None, stdout=None, stderr=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="/var/lib/hotpot-firewall")
    parser.add_argument("--approve")
    parser.add_argument("--maintenance-confirmed", action="store_true")
    parser.add_argument("action", choices=("describe", "apply", "rollback"))
    parser.add_argument("identifier")
    args = parser.parse_args(argv)
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        if args.action == "describe":
            if args.approve is not None or args.maintenance_confirmed:
                raise ValueError("describe does not accept execution flags")
            record = load_record(args.state_dir, args.identifier)
            _, plan, _ = validate_record(record)
            print(json.dumps({"record_id": args.identifier,
                              "apply_digest": approval_digest(plan),
                              "rollback_digest": approval_digest(plan, "rollback"),
                              "family": plan["family"], "backend": plan["backend"],
                              "previous": plan["previous"], "desired": plan["desired"],
                              "hooks": plan["hooks"]}, sort_keys=True),
                  file=stdout)
            return 0
        execute(args.state_dir, args.identifier, args.action, args.approve,
                args.maintenance_confirmed)
    except RecoveryRequired:
        print("Firewall state uncertain; stop and inspect locally before further writes.", file=stderr)
        return 3
    except TransactionError:
        print("Firewall transaction failed; original state verified or restored.", file=stderr)
        return 2
    except (ValueError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        print("Firewall operation refused; verify approval, maintenance and host support.", file=stderr)
        return 1
    print(json.dumps({"status": "configuration-matched", "action": args.action,
                      "record_id": args.identifier}, sort_keys=True), file=stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
