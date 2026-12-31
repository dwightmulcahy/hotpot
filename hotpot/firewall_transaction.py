"""Single-family, injected-runner transaction layer. No subprocess integration."""
from dataclasses import replace
import hashlib
import hmac
import json

from hotpot.firewall_policy import compile_policy
from hotpot.firewall_snapshot import fingerprint, validate_freshness


class TransactionError(RuntimeError):
    """A transaction failed; observed state is unchanged or restored."""


class RecoveryRequired(RuntimeError):
    """State is unknown or drifted; further writes require operator review."""


def approval_digest(transaction, action="apply"):
    if action not in ("apply", "rollback"):
        raise ValueError("unknown approval action")
    payload = json.dumps([action, transaction], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def _approve(transaction, approval, action):
    if not isinstance(approval, str) or not approval.isascii() or not hmac.compare_digest(
        approval_digest(transaction, action), approval
    ):
        raise ValueError("explicit approval for this transaction required")


def _single_family(policies, previous_policies, family):
    other = 6 if family == 4 else 4
    if any(compile_policy(policies)[other].values()) or (
        previous_policies is not None and any(compile_policy(previous_policies)[other].values())
    ):
        raise ValueError("cross-family transactions unsupported")


def _expected(before, transaction):
    rules, policies = dict(before.rules), dict(before.policies)
    for parent, chain in transaction["hooks"].items():
        if transaction["previous"] is None:
            rules[parent] = (("-j", chain), *rules[parent])
        rules[chain] = transaction["desired"][chain]
        policies[chain] = "-"
    return replace(before, rules=rules, policies=policies)


def _script(transaction, rollback=False):
    """Generate a single filter-table delta from compiler-produced rule tuples.

    Delete exact previously managed rules only; never flush a table or chain.
    """
    previous, desired = transaction["previous"], transaction["desired"]
    lines = ["*filter"]
    for parent, chain in transaction["hooks"].items():
        old = desired[chain] if rollback else (previous or {}).get(chain, ())
        new = (previous or {}).get(chain, ()) if rollback else desired[chain]
        if previous is None and not rollback:
            lines.append(f"-N {chain}")
            lines.append(f"-I {parent} 1 -j {chain}")
        for rule in old:
            lines.append(" ".join(("-D", chain, *rule)))
        for rule in new:
            lines.append(" ".join(("-A", chain, *rule)))
        if rollback and previous is None:
            lines.append(f"-D {parent} -j {chain}")
            lines.append(f"-X {chain}")
    return "\n".join([*lines, "COMMIT", ""])


def _restore_args(snapshot, test):
    if snapshot.backend not in ("iptables-legacy", "iptables-nft"):
        raise ValueError("unsupported restore backend")
    command = "iptables-restore" if snapshot.family == 4 else "ip6tables-restore"
    return (command, "--noflush", "--wait", "5", *(("--test",) if test else ()))


def _snapshot(capture):
    try:
        return capture()
    except Exception as exc:
        raise RecoveryRequired("cannot establish current firewall state") from exc


def _commit_delta(capture, restore, expected_before, script):
    restore(_restore_args(expected_before, True), script)
    if fingerprint(_snapshot(capture)) != fingerprint(expected_before):
        raise ValueError("firewall changed after restore preflight")
    restore(_restore_args(expected_before, False), script)


def _rollback(capture, restore, before, expected, transaction):
    current = _snapshot(capture)
    if fingerprint(current) != fingerprint(expected):
        raise RecoveryRequired("unexpected firewall state; refused automatic rollback")
    if fingerprint(before) == fingerprint(expected):
        return
    try:
        _commit_delta(capture, restore, expected, _script(transaction, rollback=True))
    except Exception as exc:
        # A runner may report failure even when the table commit succeeded.
        if fingerprint(_snapshot(capture)) != fingerprint(before):
            raise RecoveryRequired("rollback outcome not verified") from exc
    if fingerprint(_snapshot(capture)) != fingerprint(before):
        raise RecoveryRequired("rollback postcondition failed")


def apply_review(transaction, approval, policies, previous_policies, capture, restore, lock):
    """Apply a single reviewed family, with automatic rollback of exact expected state.

    The caller's trusted lock must coordinate maintenance with every managed
    writer. The injected runner must raise on nonzero exit and use no shell.
    The caller must retain the separately approved before snapshot for rollback.
    """
    _approve(transaction, approval, "apply")
    policies = tuple(policies)
    previous_policies = tuple(previous_policies) if previous_policies is not None else None
    with lock:
        before = _snapshot(capture)
        validate_freshness(before, transaction, policies, previous_policies)
        _single_family(policies, previous_policies, before.family)
        expected = _expected(before, transaction)
        if fingerprint(expected) == fingerprint(before):
            return before
        try:
            _commit_delta(capture, restore, before, _script(transaction))
        except Exception as exc:
            observed = _snapshot(capture)
            if fingerprint(observed) == fingerprint(before):
                raise TransactionError("restore failed; original state verified") from exc
            if fingerprint(observed) == fingerprint(expected):
                _rollback(capture, restore, before, expected, transaction)
                raise TransactionError("restore failed; original state restored") from exc
            raise RecoveryRequired("unexpected restore outcome; no further writes") from exc
        if fingerprint(_snapshot(capture)) != fingerprint(expected):
            raise RecoveryRequired("postcondition failed; no further writes")
        return before


def rollback_review(transaction, approval, policies, previous_policies, before,
                    capture, restore, lock):
    """Explicit rollback only from exactly the expected applied state."""
    _approve(transaction, approval, "rollback")
    policies = tuple(policies)
    previous_policies = tuple(previous_policies) if previous_policies is not None else None
    with lock:
        validate_freshness(before, transaction, policies, previous_policies)
        _single_family(policies, previous_policies, before.family)
        _rollback(capture, restore, before, _expected(before, transaction), transaction)
