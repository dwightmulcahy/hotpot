"""Produce deduplicated drift-review events and a bounded offline state record."""
from __future__ import annotations

import argparse
import json
import sys

from scripts.audit_backend_exposure import _identifier, _object, _unique
from scripts.detect_deployment_drift import ACTIONS

LIMIT = 256 * 1024
MAX_FIELDS = 2048
MAX_EVENTS = 128
STATUSES = {"matched", "unknown", "drift", "unsafe-intent"}
FIELDS = set(ACTIONS) | {"application", "intent"}


def _time(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid timestamp")
    return value


def _items(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("invalid bounded list")
    return value


def _key(value):
    _object(value, {"id", "field", "status"})
    ident = _identifier(value["id"])
    field, status = value["field"], value["status"]
    if (field not in FIELDS or status not in STATUSES or
            field == "application" and status != "unknown" or
            field == "intent" and status not in ("drift", "unknown")):
        raise ValueError("invalid finding state")
    return ident, field


def _states(values):
    result = {}
    for item in _items(values, MAX_FIELDS):
        key = _key(item)
        if key in result:
            raise ValueError("duplicate finding")
        result[key] = item["status"]
    return result


def _severity_action(field, status):
    if field == "intent":
        return "high", "review-registry-and-policy"
    if field == "application":
        return "review", "collect-reviewed-intent-and-evidence"
    severity, action = ACTIONS[field]
    if status == "matched":
        return "none", "none"
    return ("review" if status == "unknown" else severity), action


def _report(report):
    _object(report, {"schema", "evidence", "applications", "unregistered_count", "protection", "automatic_apply"})
    if (type(report["schema"]) is not int or report["schema"] != 1 or
            report["evidence"] not in ("stale", "current") or
            report["protection"] != "unverified" or report["automatic_apply"] is not False):
        raise ValueError("invalid drift report")
    count = report["unregistered_count"]
    if type(count) is not int or not 0 <= count <= 256:
        raise ValueError("invalid count")
    result, ids = [], set()
    for app in _items(report["applications"], 256):
        _object(app, {"id", "status", "findings"})
        ident = _identifier(app["id"])
        if ident in ids:
            raise ValueError("duplicate app")
        ids.add(ident)
        statuses = set()
        for finding in _items(app["findings"], len(FIELDS)):
            _object(finding, {"field", "status", "severity", "action"})
            item = {"id": ident, "field": finding["field"], "status": finding["status"]}
            _key(item)
            if (finding["severity"], finding["action"]) != _severity_action(item["field"], item["status"]):
                raise ValueError("invalid remediation code")
            if report["evidence"] == "stale" and item["status"] == "matched":
                raise ValueError("stale match")
            statuses.add(item["status"])
            result.append(item)
        overall = "drift" if statuses & {"drift", "unsafe-intent"} else (
            "unknown" if "unknown" in statuses else "matched")
        if not statuses or app["status"] != overall:
            raise ValueError("invalid app status")
    return _states(result), count


def _event(value):
    _object(value, {"id", "field", "status", "time", "kind"})
    _key({key: value[key] for key in ("id", "field", "status")})
    _time(value["time"])
    if value["kind"] not in ("new", "changed", "comparison-matched"):
        raise ValueError("invalid event")
    if (value["kind"] == "comparison-matched") != (value["status"] == "matched"):
        raise ValueError("invalid match event")
    return value


def _state(previous, now):
    if previous is None:
        return {}, [], None
    _object(previous, {"schema", "observed_at", "findings", "history", "unregistered_count"})
    if type(previous["schema"]) is not int or previous["schema"] != 1:
        raise ValueError("invalid state version")
    timestamp = _time(previous["observed_at"])
    if timestamp >= now:
        raise ValueError("replayed or out-of-order report")
    events = [_event(item) for item in _items(previous["history"], MAX_EVENTS)]
    times = [event["time"] for event in events]
    if times != sorted(times) or any(value > timestamp for value in times):
        raise ValueError("invalid history order")
    count = previous["unregistered_count"]
    if type(count) is not int or not 0 <= count <= 256:
        raise ValueError("invalid prior count")
    return _states(previous["findings"]), events, count


def advance(report, previous, *, observed_at):
    """Operator supplies prior redacted state; no durable writes or alert delivery."""
    now = _time(observed_at)
    current, count = _report(report)
    old, history, old_count = _state(previous, now)
    # Absent facts are unknown, never proof of recovery.
    keys = sorted(current.keys() | old.keys())
    if len(keys) > MAX_FIELDS:
        raise ValueError("state limit")
    events = []
    findings = []
    for ident, field in keys:
        key = ident, field
        current_status = current.get(key, "unknown")
        prior = old.get(key)
        item = {"id": ident, "field": field, "status": current_status}
        findings.append(item)
        if current_status == prior or (prior is None and current_status == "matched"):
            continue
        kind = ("comparison-matched" if current_status == "matched" else
                "new" if prior is None else "changed")
        events.append({**item, "kind": kind, "time": now})
    next_state = {"schema": 1, "observed_at": now, "findings": findings,
                  "history": (history + events)[-MAX_EVENTS:], "unregistered_count": count}
    return {"schema": 1, "events": events, "unregistered_count_changed": (old_count or 0) != count,
            "unregistered_count": count, "state": next_state,
            "protection": "unverified", "delivery": "not-performed"}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("input limit")
        payload = _object(json.loads(raw, object_pairs_hook=_unique), {"report", "previous", "observed_at"})
        result = advance(payload["report"], payload["previous"], observed_at=payload["observed_at"])
    except (ValueError, TypeError, OverflowError, RecursionError, OSError):
        print('{"schema":1,"status":"invalid-input"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
