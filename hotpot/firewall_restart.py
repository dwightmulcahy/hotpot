"""Offline restart/reconciliation assessment: no host commands or mutation."""
import argparse
import json
import re
import sys

from hotpot.firewall_host import load_record, validate_record
from hotpot.firewall_policy import BACKEND_CHAIN, LISTENER_CHAIN, check_snapshot
from hotpot.firewall_snapshot import detect_backend, fingerprint, parse_snapshot, review_plan
from hotpot.firewall_transaction import approval_digest

_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
_MAX_INPUT = 4_000_000
_MAX_ATTEMPTS = 6


def approved_desired(record, approval):
    """Reconstruct approved desired rules from immutable root-local review evidence."""
    _, plan, (policies, previous) = validate_record(record)
    if approval != approval_digest(plan):
        raise ValueError("approved original apply digest required")
    expected_bridges = {p.worker_bridge for p in policies if p.worker_bridge is not None}
    return plan, policies, previous, expected_bridges


def _status(value, reason, stale=False, fresh_review=False):
    return {"status": value, "reason": reason, "original_review_stale": stale,
            "fresh_review_possible": fresh_review, "automatic_apply": False}


def assess_restart(record, approval, observation):
    """Compare one operator-supplied read-only observation with the approved desired state.

    Bridge names indicate readiness only, not membership, isolation or reachability.
    """
    plan, policies, _, expected_bridges = approved_desired(record, approval)
    if observation is None:
        return _status("waiting-readiness", "capture-unavailable")
    if not isinstance(observation, dict) or set(observation) != {"version", "snapshot", "bridges"}:
        raise ValueError("invalid restart observation")
    version, text, bridges = (observation[k] for k in ("version", "snapshot", "bridges"))
    if not isinstance(version, str) or not isinstance(text, str) or not isinstance(bridges, list):
        raise ValueError("invalid restart evidence")
    if len(bridges) > 256 or any(not isinstance(name, str) or not _NAME.fullmatch(name)
                                 for name in bridges):
        raise ValueError("invalid bridge evidence")
    prefix = "iptables " if plan["family"] == 4 else "ip6tables "
    try:
        backend = detect_backend(version)
        if not version.startswith(prefix) or backend != plan["backend"]:
            return _status("unverifiable", "backend-or-family-changed")
        observed = parse_snapshot(text, plan["family"], backend)
    except ValueError:
        return _status("unverifiable", "unsupported-or-incomplete-capture")
    stale = fingerprint(observed) != plan["expected_fingerprint"]
    if "DOCKER-USER" not in observed.rules or not expected_bridges <= set(bridges):
        return _status("waiting-readiness", "docker-chain-or-worker-bridge-missing", stale)
    hook = observed.rules["FORWARD"][:1]
    if hook != (("-j", "DOCKER-USER"),):
        # An absent hook can occur while Docker is rebuilding; a conflicting
        # nonempty ordering is not a readiness success or safe repair target.
        if not hook:
            return _status("waiting-readiness", "docker-forward-hook-missing", stale)
        return _status("drift", "docker-forward-order-unverified", stale)
    desired = {plan["family"]: plan["desired"]}
    if check_snapshot(desired, {plan["family"]: observed.rules}, backend) == "configuration-matched":
        try:
            review_plan(observed, policies, policies)
        except ValueError:
            return _status("drift", "unexpected-managed-reference", stale)
        return _status("configuration-matched", "managed-rules-and-hooks-match", stale)
    # A completely absent managed scope may permit a new review. Never reuse the
    # old approval; counters, firmware and external topology are separate evidence.
    if not ({BACKEND_CHAIN, LISTENER_CHAIN} & observed.rules.keys()):
        try:
            review_plan(observed, policies)
        except ValueError:
            return _status("drift", "managed-scope-conflict", stale)
        return _status("drift", "managed-rules-absent", stale, fresh_review=True)
    return _status("drift", "managed-rules-or-hooks-changed", stale)


def wait_readiness(record, approval, observe, sleep, attempts=3, delay=2):
    """Bounded restart readiness checks using explicitly injected read-only observation.

    The caller must separately bound each capture's runtime. No subprocess,
    background process or scheduling is performed by this function.
    """
    if type(attempts) is not int or not 1 <= attempts <= _MAX_ATTEMPTS:
        raise ValueError("attempt limit must be 1 through 6")
    if type(delay) is not int or not 0 <= delay <= 5:
        raise ValueError("delay must be 0 through 5 seconds")
    approved_desired(record, approval)
    for index in range(attempts):
        result = assess_restart(record, approval, observe())
        result["attempts"] = index + 1
        if result["status"] != "waiting-readiness":
            return result
        if index + 1 < attempts:
            sleep(delay)
    result["status"] = "unverifiable"
    result["reason"] = "restart-readiness-timeout"
    return result


def replay_observations(record, approval, observations):
    """Assess bounded recorded samples without executing or sleeping."""
    if not isinstance(observations, list) or not 1 <= len(observations) <= _MAX_ATTEMPTS:
        raise ValueError("one through six observations required")
    iterator = iter(observations)
    return wait_readiness(record, approval, lambda: next(iterator), lambda _: None,
                          attempts=len(observations), delay=0)


def main(argv=None, stdin=None, stdout=None, stderr=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="/var/lib/hotpot-firewall")
    parser.add_argument("--approved-original-digest", required=True)
    parser.add_argument("identifier")
    args = parser.parse_args(argv)
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        record = load_record(args.state_dir, args.identifier)
        raw = stdin.read(_MAX_INPUT + 1)
        if len(raw) > _MAX_INPUT:
            raise ValueError("restart evidence exceeds size bound")
        result = replay_observations(record, args.approved_original_digest, json.loads(raw))
    except (ValueError, TypeError, OSError, RuntimeError):
        print("Restart assessment refused; verify local approved record and evidence.", file=stderr)
        return 1
    print(json.dumps(result, sort_keys=True), file=stdout)
    return 0 if result["status"] == "configuration-matched" else 2


if __name__ == "__main__":
    raise SystemExit(main())
