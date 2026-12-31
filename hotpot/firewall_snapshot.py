"""Read-only filter snapshot parser and offline guarded transaction planner."""
from dataclasses import dataclass
import hashlib
import json
import re
import shlex

from hotpot.firewall_policy import BACKEND_CHAIN, LISTENER_CHAIN, compile_policy

_CHAIN = re.compile(r"[A-Za-z0-9_.-]{1,28}")
_VERSION = re.compile(r"ip6?tables v[0-9]+(?:\.[0-9]+){1,3} \((legacy|nf_tables)\)")
_COUNTERS = re.compile(r"\[([0-9]{1,20}):([0-9]{1,20})\]")
_HOOKS = {"DOCKER-USER": BACKEND_CHAIN, "INPUT": LISTENER_CHAIN}


@dataclass(frozen=True)
class Snapshot:
    backend: str
    family: int
    rules: dict
    counters: dict
    policies: dict


def detect_backend(version):
    match = _VERSION.fullmatch(version.strip())
    if not match:
        raise ValueError("unrecognized iptables backend")
    return "iptables-nft" if match[1] == "nf_tables" else "iptables-legacy"


def _normalize(tokens):
    # Only normalize the small grammar emitted by our policy compiler.
    # Preserve unknown administrator rules verbatim; never reinterpret them.
    if len(tokens) == 2 and tokens[0] == "-j":
        return tuple(tokens)
    options = {}
    if len(tokens) % 2:
        return tuple(tokens)
    for option, value in zip(tokens[::2], tokens[1::2]):
        if option not in ("-i", "-o", "-s", "-p", "-d", "-m", "--dport", "-j") or option in options:
            return tuple(tokens)
        options[option] = value
    if not {"-p", "-d", "--dport", "-j"} <= options.keys():
        return tuple(tokens)
    if options["-p"] != "tcp" or options.get("-m", "tcp") != "tcp":
        return tuple(tokens)
    if options["-j"] not in ("RETURN", "DROP"):
        return tuple(tokens)
    return tuple(part for option in ("-i", "-o", "-s", "-p", "-d", "--dport", "-j")
                 if option in options for part in (option, options[option]))


def parse_snapshot(text, family, backend):
    """Parse exactly one filter table from iptables-save -c -t filter output."""
    if family not in (4, 6) or backend not in ("iptables-legacy", "iptables-nft"):
        raise ValueError("unsupported snapshot scope")
    if len(text) > 2_000_000:
        raise ValueError("snapshot exceeds size limit")
    policies, rules, counters = {}, {}, {}
    state = "before"
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if line == "*filter" and state == "before":
            state = "table"
            continue
        if line == "COMMIT" and state == "table":
            state = "complete"
            continue
        if state != "table":
            raise ValueError("unexpected table framing")
        if line.startswith(":"):
            fields = line[1:].split()
            if (len(fields) != 3 or not _CHAIN.fullmatch(fields[0]) or fields[0] in rules
                    or fields[1] not in ("-", "ACCEPT", "DROP")
                    or not _COUNTERS.fullmatch(fields[2])):
                raise ValueError("invalid chain declaration")
            name, policy, _ = fields
            policies[name], rules[name], counters[name] = policy, [], []
            continue
        counter, sep, command = line.partition(" ")
        match = _COUNTERS.fullmatch(counter)
        if not sep or not match:
            raise ValueError("missing rule counters")
        tokens = shlex.split(command)
        if len(tokens) < 4 or tokens[0] != "-A" or tokens[1] not in rules:
            raise ValueError("invalid rule declaration")
        chain = tokens[1]
        rules[chain].append(_normalize(tokens[2:]))
        counters[chain].append(tuple(map(int, match.groups())))
    if state != "complete" or not {"INPUT", "FORWARD", "OUTPUT"} <= rules.keys():
        raise ValueError("incomplete filter table")
    return Snapshot(backend, family, {k: tuple(v) for k, v in rules.items()},
                    {k: tuple(v) for k, v in counters.items()}, policies)


def capture_snapshot(run, family):
    """Pass only fixed read-only argv to an injected runner; never invoke a shell."""
    if family not in (4, 6):
        raise ValueError("unsupported family")
    command = "iptables" if family == 4 else "ip6tables"
    backend = detect_backend(run((command, "--version")))
    return parse_snapshot(run((command + "-save", "-c", "-t", "filter")), family, backend)


def fingerprint(snapshot):
    """Bind a reviewed plan to exact rule ordering and policies, not moving counters."""
    payload = [snapshot.backend, snapshot.family, snapshot.rules, snapshot.policies]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _validate_scope(snapshot, previous):
    # Require unconditional first FORWARD hook. Unknown ordering is a blocker.
    if snapshot.rules.get("FORWARD", ())[:1] != (("-j", "DOCKER-USER"),):
        raise ValueError("unsupported Docker forwarding order")
    for parent, chain in _HOOKS.items():
        if parent not in snapshot.rules:
            raise ValueError("required hook parent missing")
        existing = chain in snapshot.rules
        if existing and (snapshot.policies[chain] != "-" or previous is None
                         or snapshot.rules[chain] != previous[chain]
                         or snapshot.rules[parent][:1] != (("-j", chain),)):
            raise ValueError("managed chain collision or drift")
        if not existing and previous is not None:
            raise ValueError("previous managed chain missing")
        for name, rules in snapshot.rules.items():
            for index, rule in enumerate(rules):
                if chain in rule and not (existing and name == parent and index == 0
                                          and rule == ("-j", chain)):
                    raise ValueError("unexpected managed chain reference")


def review_plan(snapshot, policies, previous_policies=None):
    """Return a data-only transaction description, never an executable command list.

    The caller supplies a previously approved exact managed policy for updates.
    New chains must be absent; existing chains may not be adopted by name alone.
    """
    desired = compile_policy(policies)[snapshot.family]
    previous = (compile_policy(previous_policies)[snapshot.family]
                if previous_policies is not None else None)
    if not any(desired.values()):
        raise ValueError("empty managed policy")
    _validate_scope(snapshot, previous)
    return {"schema": 1, "backend": snapshot.backend, "family": snapshot.family,
            "expected_fingerprint": fingerprint(snapshot),
            "hooks": dict(_HOOKS), "previous": previous, "desired": desired}


def validate_freshness(snapshot, transaction, policies, previous_policies=None):
    if transaction.get("expected_fingerprint") != fingerprint(snapshot):
        raise ValueError("stale firewall review")
    if transaction != review_plan(snapshot, policies, previous_policies):
        raise ValueError("modified firewall review")
