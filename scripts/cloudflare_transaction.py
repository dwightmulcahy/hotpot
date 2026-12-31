"""Scoped Cloudflare route/CNAME transactions with explicit approval and re-read guards."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
import time

if __package__:
    from .cloudflare_route_plan import (
        CloudflarePlanError, ReadClient, plan_route, _spec, _hostname, _origin,
        _id, _json, _unique, HEX, ID, TOKEN, LIMIT, MAX_ROUTES,
    )
    from .cloudflare_local_read import (
        ScopedReadTransport, read_scope_digest, read_token_file, _bounded_request,
    )
else:
    from cloudflare_route_plan import (
        CloudflarePlanError, ReadClient, plan_route, _spec, _hostname, _origin,
        _id, _json, _unique, API, HEX, UUID, ID, TOKEN, LIMIT, MAX_ROUTES,
    )
    from cloudflare_local_read import (
        ScopedReadTransport, read_scope_digest, read_token_file, _bounded_request,
    )

MAX_WINDOW = 600
INPUT_LIMIT = 32768
DIGEST = re.compile(r"[0-9a-f]{64}")
PLAN_FIELDS = {"schema", "target", "window_ref", "issued_at", "expires_at",
               "projection_digest", "before", "route_action", "dns_action",
               "route_index", "old_origin", "after_config_hash", "approval_digest"}
STATE_FIELDS = {"version", "config_hash", "dns_hash"}


def _hash(value):
    try:
        data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise CloudflarePlanError("invalid transaction evidence") from None
    return hashlib.sha256(data).hexdigest()


def _object(value, fields):
    if not isinstance(value, dict) or set(value) != fields:
        raise CloudflarePlanError("unsupported transaction fields")
    return value


def _digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise CloudflarePlanError("invalid transaction digest")
    return value


def _window(ref, issued, expires, *, current=True):
    _id(ref, ID)
    if type(issued) is not int or type(expires) is not int or not 0 < expires - issued <= MAX_WINDOW:
        raise CloudflarePlanError("invalid exclusive operator window")
    if current and not issued <= time.time() < expires:
        raise CloudflarePlanError("operator window expired or not active")


def _config_path(spec):
    return f"/accounts/{spec['account_id']}/cfd_tunnel/{spec['tunnel_id']}/configurations"


def _dns_path(spec):
    return f"/zones/{spec['zone_id']}/dns_records"


def _simple_config(config):
    """Support only full configurations that can be preserved without secret/custom policy."""
    if (not isinstance(config, dict) or set(config) - {"ingress", "originRequest"}
            or config.get("originRequest") not in (None, {})):
        raise CloudflarePlanError("custom global tunnel configuration requires manual review")
    rows = config.get("ingress")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROUTES:
        raise CloudflarePlanError("invalid complete ingress configuration")
    for index, row in enumerate(rows):
        if (not isinstance(row, dict) or set(row) - {"hostname", "service", "path", "originRequest"}
                or row.get("originRequest") not in (None, {}) or row.get("path") not in (None, "")):
            raise CloudflarePlanError("custom ingress configuration requires manual review")
        host, service = row.get("hostname"), row.get("service")
        if index == len(rows) - 1:
            if host is not None or service != "http_status:404":
                raise CloudflarePlanError("required terminal 404 catchall missing")
        else:
            if not isinstance(host, str):
                raise CloudflarePlanError("unexpected early catchall")
            _hostname(host[2:] if host.startswith("*.") else host)
            if service != "http_status:404":
                _origin(service)
    return config


def _dns_body(spec):
    return {"name": spec["hostname"], "type": "CNAME",
            "content": f"{spec['tunnel_id']}.cfargotunnel.com",
            "proxied": True, "ttl": 1}


def _dns_record(row, spec):
    if not isinstance(row, dict):
        raise CloudflarePlanError("invalid exact DNS evidence")
    _id(row.get("id"), HEX)
    expected = _dns_body(spec)
    if any(row.get(key) != value or (key == "proxied" and row.get(key) is not True)
           or (key == "ttl" and type(row.get(key)) is not int) for key, value in expected.items()):
        raise CloudflarePlanError("conflicting existing DNS record")
    # Full matching record is kept only in memory to bind exact state by
    # digest; unknown comments/tags/metadata are never printed or persisted.
    return row


@dataclass
class _State:
    version: int
    config: dict = field(repr=False)
    dns: list = field(repr=False)

    @property
    def metadata(self):
        return {"version": self.version, "config_hash": _hash(self.config), "dns_hash": _hash(self.dns)}


def _state(client, spec):
    result = client._get(_config_path(spec))["result"]
    if (not isinstance(result, dict) or result.get("source") != "cloudflare"
            or result.get("tunnel_id") != spec["tunnel_id"]
            or ("account_id" in result and result["account_id"] != spec["account_id"])
            or type(result.get("version")) is not int or result["version"] < 0):
        raise CloudflarePlanError("complete versioned remote tunnel evidence required")
    config = deepcopy(_simple_config(result.get("config")))
    rows = client._list(_dns_path(spec), {"name.exact": spec["hostname"]})
    if len(rows) > 1:
        raise CloudflarePlanError("ambiguous exact DNS inventory")
    dns = [deepcopy(_dns_record(row, spec)) for row in rows]
    return _State(result["version"], config, dns)


def _route_change(config, spec):
    rows = config["ingress"]
    host = spec["hostname"]
    matches = []
    for index, row in enumerate(rows[:-1]):
        name = row["hostname"]
        if name.startswith("*.") and host.endswith(name[1:]):
            raise CloudflarePlanError("wildcard shadow route requires review")
        if name == host:
            matches.append(index)
    modified = deepcopy(config)
    if not matches:
        if len(rows) >= MAX_ROUTES:
            raise CloudflarePlanError("ingress configuration limit")
        index = len(rows) - 1
        modified["ingress"].insert(index, {"hostname": host, "service": spec["trusted_proxy_origin"]})
        return "propose-insert-before-catchall", index, None, modified
    if len(matches) != 1:
        raise CloudflarePlanError("duplicate target route")
    index = matches[0]
    prior = rows[index]["service"]
    if prior == "http_status:404":
        raise CloudflarePlanError("explicit blocking route requires review")
    if prior == spec["trusted_proxy_origin"]:
        return "retain", index, prior, modified
    modified["ingress"][index]["service"] = spec["trusted_proxy_origin"]
    return "propose-origin-change", index, prior, modified


def prepare_transaction(client, specification, window_ref, issued_at, expires_at):
    spec = _spec(specification)
    _window(window_ref, issued_at, expires_at)
    proposal = plan_route(client, spec)
    if proposal.status not in ("proposal-only", "no-change") or proposal.tunnel_status != "healthy":
        raise CloudflarePlanError("conflict or unhealthy tunnel requires operator review")
    before = _state(client, spec)
    action, index, prior, modified = _route_change(before.config, spec)
    dns_action = "retain" if before.dns else "propose-create-proxied-cname"
    if action != proposal.route_action or dns_action != proposal.dns_action:
        raise CloudflarePlanError("provider projection changed during preparation")
    plan = {"schema": 1, "target": spec, "window_ref": window_ref,
            "issued_at": issued_at, "expires_at": expires_at,
            "projection_digest": proposal.projection_digest, "before": before.metadata,
            "route_action": action, "dns_action": dns_action, "route_index": index,
            "old_origin": prior, "after_config_hash": _hash(modified)}
    return {**plan, "approval_digest": _hash(plan)}


def _meta(value):
    _object(value, STATE_FIELDS)
    if type(value["version"]) is not int or value["version"] < 0:
        raise CloudflarePlanError("invalid provider version evidence")
    _digest(value["config_hash"])
    _digest(value["dns_hash"])


def _plan(value, *, current):
    _object(value, PLAN_FIELDS)
    spec = _spec(value["target"])
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise CloudflarePlanError("unsupported transaction schema")
    _window(value["window_ref"], value["issued_at"], value["expires_at"], current=current)
    for key in ("projection_digest", "after_config_hash", "approval_digest"):
        _digest(value[key])
    _meta(value["before"])
    action = value["route_action"]
    if (action not in ("retain", "propose-insert-before-catchall", "propose-origin-change")
            or value["dns_action"] not in ("retain", "propose-create-proxied-cname")
            or type(value["route_index"]) is not int or not 0 <= value["route_index"] < MAX_ROUTES):
        raise CloudflarePlanError("unsupported exact change action")
    if action == "propose-insert-before-catchall":
        if value["old_origin"] is not None:
            raise CloudflarePlanError("unexpected prior route")
    else:
        _origin(value["old_origin"])
        if (action == "retain") != (value["old_origin"] == spec["trusted_proxy_origin"]):
            raise CloudflarePlanError("unexpected prior route")
    digest = _hash({key: item for key, item in value.items() if key != "approval_digest"})
    if digest != value["approval_digest"]:
        raise CloudflarePlanError("transaction plan changed")
    return spec


def _approve(value, approval, *, current=True):
    spec = _plan(value, current=current)
    if approval != value["approval_digest"]:
        raise CloudflarePlanError("exact transaction approval required")
    return spec


def _tokens(client, write_token):
    if (not isinstance(client, ReadClient) or not isinstance(write_token, str)
            or not TOKEN.fullmatch(write_token) or write_token == client._token):
        raise CloudflarePlanError("distinct scoped read and write tokens required")


def _write(spec, token, action, value, request):
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    body = None
    if action == "route":
        method, path = "PUT", _config_path(spec)
        payload = {"config": _simple_config(value)}
    elif action == "create":
        method, path, payload = "POST", _dns_path(spec), _dns_body(spec)
        if value is not None:
            raise CloudflarePlanError("unexpected create payload")
    elif action == "delete":
        method, path, payload = "DELETE", _dns_path(spec) + "/" + _id(value, HEX), None
    else:
        raise CloudflarePlanError("unsupported provider mutation")
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
        if len(body) > LIMIT:
            raise CloudflarePlanError("provider request size limit")
    try:
        result = _json(request(method, "/client/v4" + path, headers, body))["result"]
    except Exception:
        raise CloudflarePlanError("provider mutation outcome uncertain") from None
    return result


def _fresh(client, spec, metadata):
    state = _state(client, spec)
    if state.metadata != metadata:
        raise CloudflarePlanError("provider state changed; no further mutation permitted")
    return state


def _receipt(plan, status, stage, state=None, created=None):
    return {"schema": 1, "status": status, "stage": stage,
            "plan_digest": plan["approval_digest"], "applied_state": state,
            "state_verified": status != "manual-recovery-required",
            "created_dns_id": created}


def apply_transaction(client, write_token, plan, approval, *, request):
    spec = _approve(plan, approval)
    _tokens(client, write_token)
    fresh = prepare_transaction(client, spec, plan["window_ref"], plan["issued_at"], plan["expires_at"])
    if fresh != plan:
        raise CloudflarePlanError("stale or changed transaction plan")
    before = _fresh(client, spec, plan["before"])
    expected = before.metadata
    created = None
    stage = "no-mutation"
    if plan["route_action"] == plan["dns_action"] == "retain":
        return _receipt(plan, "no-change", stage, expected)
    try:
        if plan["route_action"] != "retain":
            _window(plan["window_ref"], plan["issued_at"], plan["expires_at"])
            before = _fresh(client, spec, expected)
            action, index, prior, modified = _route_change(before.config, spec)
            if (action, index, prior, _hash(modified)) != (
                    plan["route_action"], plan["route_index"], plan["old_origin"], plan["after_config_hash"]):
                raise CloudflarePlanError("exact route mutation changed")
            _window(plan["window_ref"], plan["issued_at"], plan["expires_at"])
            stage = "route-write-attempted"
            _write(spec, write_token, "route", modified, request)
            expected = {"version": before.version + 1, "config_hash": plan["after_config_hash"],
                        "dns_hash": before.metadata["dns_hash"]}
            _fresh(client, spec, expected)
            stage = "route-write-verified"
        if plan["dns_action"] != "retain":
            _window(plan["window_ref"], plan["issued_at"], plan["expires_at"])
            state = _fresh(client, spec, expected)
            if state.dns:
                raise CloudflarePlanError("DNS record appeared before creation")
            _window(plan["window_ref"], plan["issued_at"], plan["expires_at"])
            stage = "dns-create-attempted"
            created_record = _dns_record(_write(spec, write_token, "create", None, request), spec)
            created = _id(created_record["id"], HEX)
            state = _state(client, spec)
            if (state.version != expected["version"] or state.metadata["config_hash"] != expected["config_hash"]
                    or len(state.dns) != 1 or state.dns[0]["id"] != created or _hash(state.dns[0]) != _hash(created_record)):
                raise CloudflarePlanError("created DNS state not verified")
            expected = state.metadata
            stage = "dns-create-verified"
        return _receipt(plan, "applied", stage, expected, created)
    except CloudflarePlanError:
        if stage == "no-mutation":
            raise
        return _receipt(plan, "manual-recovery-required", stage, expected, created)


def _applied(plan, receipt):
    _object(receipt, {"schema", "status", "stage", "plan_digest", "applied_state", "created_dns_id", "state_verified"})
    if (type(receipt["schema"]) is not int or receipt["schema"] != 1
            or receipt["status"] != "applied" or receipt["state_verified"] is not True
            or receipt["plan_digest"] != plan["approval_digest"]
            or receipt["stage"] != ("dns-create-verified" if plan["dns_action"] != "retain" else "route-write-verified")):
        raise CloudflarePlanError("complete applied receipt required")
    state = receipt["applied_state"]
    _meta(state)
    if (state["config_hash"] != plan["after_config_hash"] or
            state["version"] != plan["before"]["version"] + int(plan["route_action"] != "retain")):
        raise CloudflarePlanError("applied route receipt inconsistent")
    if plan["dns_action"] == "retain":
        if receipt["created_dns_id"] is not None or state["dns_hash"] != plan["before"]["dns_hash"]:
            raise CloudflarePlanError("unexpected created DNS receipt")
    else:
        _id(receipt["created_dns_id"], HEX)
        if plan["before"]["dns_hash"] != _hash([]) or state["dns_hash"] == _hash([]):
            raise CloudflarePlanError("created DNS receipt inconsistent")
    return state


def prepare_rollback(plan, receipt, window_ref, issued_at, expires_at):
    _plan(plan, current=False)
    _applied(plan, receipt)
    _window(window_ref, issued_at, expires_at)
    rollback = {"schema": 1, "plan_digest": plan["approval_digest"],
                "receipt_digest": _hash(receipt), "window_ref": window_ref,
                "issued_at": issued_at, "expires_at": expires_at}
    return {**rollback, "approval_digest": _hash(rollback)}


def _inverse(plan, config):
    modified = deepcopy(config)
    index = plan["route_index"]
    rows = modified["ingress"]
    spec = plan["target"]
    if index >= len(rows) - 1 or rows[index].get("hostname") != spec["hostname"] or rows[index].get("service") != spec["trusted_proxy_origin"]:
        raise CloudflarePlanError("exact applied route missing")
    if plan["route_action"] == "propose-insert-before-catchall":
        if rows[index] != {"hostname": spec["hostname"], "service": spec["trusted_proxy_origin"]}:
            raise CloudflarePlanError("inserted route no longer exact")
        rows.pop(index)
    elif plan["route_action"] == "propose-origin-change":
        rows[index]["service"] = plan["old_origin"]
    if _hash(modified) != plan["before"]["config_hash"]:
        raise CloudflarePlanError("inverse would alter unrelated ingress")
    return modified


def rollback_transaction(client, write_token, plan, receipt, rollback, approval, *, request):
    spec = _plan(plan, current=False)
    if not isinstance(rollback, dict):
        raise CloudflarePlanError("exact rollback approval required")
    _object(rollback, {"schema", "plan_digest", "receipt_digest", "window_ref",
                       "issued_at", "expires_at", "approval_digest"})
    expected_rollback = prepare_rollback(plan, receipt, rollback["window_ref"], rollback["issued_at"], rollback["expires_at"])
    if rollback != expected_rollback or approval != rollback["approval_digest"]:
        raise CloudflarePlanError("exact rollback approval required")
    _tokens(client, write_token)
    expected = _applied(plan, receipt)
    state = _fresh(client, spec, expected)
    restored = _inverse(plan, state.config)
    created = receipt["created_dns_id"]
    stage = "no-mutation"
    try:
        if created is not None:
            _window(rollback["window_ref"], rollback["issued_at"], rollback["expires_at"])
            state = _fresh(client, spec, expected)
            if len(state.dns) != 1 or state.dns[0]["id"] != created:
                raise CloudflarePlanError("created DNS record no longer exact")
            _window(rollback["window_ref"], rollback["issued_at"], rollback["expires_at"])
            stage = "dns-delete-attempted"
            result = _write(spec, write_token, "delete", created, request)
            if not isinstance(result, dict) or result.get("id") != created:
                raise CloudflarePlanError("DNS deletion outcome uncertain")
            expected = {**expected, "dns_hash": plan["before"]["dns_hash"]}
            _fresh(client, spec, expected)
            stage = "dns-delete-verified"
        if plan["route_action"] != "retain":
            _window(rollback["window_ref"], rollback["issued_at"], rollback["expires_at"])
            state = _fresh(client, spec, expected)
            if _inverse(plan, state.config) != restored:
                raise CloudflarePlanError("inverse route changed")
            _window(rollback["window_ref"], rollback["issued_at"], rollback["expires_at"])
            stage = "route-restore-attempted"
            _write(spec, write_token, "route", restored, request)
            expected = {"version": state.version + 1, "config_hash": plan["before"]["config_hash"],
                        "dns_hash": plan["before"]["dns_hash"]}
            _fresh(client, spec, expected)
            stage = "route-restore-verified"
        return _receipt(plan, "rolled-back", stage, expected)
    except CloudflarePlanError:
        if stage == "no-mutation":
            raise
        return _receipt(plan, "manual-recovery-required", stage, expected, created)



@contextmanager
def _exclusive_lock(args):
    value = args.lock_file
    if (not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,511}", value)
            or value in (args.read_token_file, args.write_token_file)):
        raise CloudflarePlanError("explicit private distinct coordination lock required")
    path = PurePosixPath(value)
    if str(path) != value or ".." in path.parts or value.startswith("//"):
        raise CloudflarePlanError("noncanonical coordination lock")
    directory = fd = None
    try:
        directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != 0):
            raise CloudflarePlanError("private empty coordination lock required")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except OSError:
        raise CloudflarePlanError("coordination lock unavailable or busy") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def _cli_client(spec, args):
    digest = read_scope_digest(spec)
    if args.approve_read_sha256 != digest:
        raise CloudflarePlanError("explicit read scope approval required")
    token = read_token_file(args.read_token_file)
    return ReadClient(token, ScopedReadTransport(spec, digest))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "apply", "prepare-rollback", "rollback"))
    parser.add_argument("--read-token-file")
    parser.add_argument("--write-token-file")
    parser.add_argument("--lock-file")
    parser.add_argument("--approve-read-sha256")
    parser.add_argument("--approve-change-sha256")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(INPUT_LIMIT + 1)
        if len(raw) > INPUT_LIMIT:
            raise CloudflarePlanError("transaction input size limit")
        value = json.loads(raw, object_pairs_hook=_unique)
        if args.operation == "prepare":
            _object(value, {"target", "window_ref", "issued_at", "expires_at"})
            spec = _spec(value["target"])
            _window(value["window_ref"], value["issued_at"], value["expires_at"])
            result = prepare_transaction(_cli_client(spec, args), spec, value["window_ref"],
                                         value["issued_at"], value["expires_at"])
        elif args.operation == "prepare-rollback":
            _object(value, {"plan", "receipt", "window_ref", "issued_at", "expires_at"})
            result = prepare_rollback(value["plan"], value["receipt"], value["window_ref"],
                                      value["issued_at"], value["expires_at"])
        elif args.operation == "apply":
            spec = _approve(value, args.approve_change_sha256)
            with _exclusive_lock(args):
                client = _cli_client(spec, args)
                token = read_token_file(args.write_token_file)
                result = apply_transaction(client, token, value, args.approve_change_sha256, request=_bounded_request)
        else:
            _object(value, {"plan", "receipt", "rollback"})
            spec = _plan(value["plan"], current=False)
            rollback = _object(value["rollback"], {"schema", "plan_digest", "receipt_digest",
                                                    "window_ref", "issued_at", "expires_at", "approval_digest"})
            expected = prepare_rollback(value["plan"], value["receipt"], rollback["window_ref"],
                                        rollback["issued_at"], rollback["expires_at"])
            if rollback != expected or args.approve_change_sha256 != expected["approval_digest"]:
                raise CloudflarePlanError("exact rollback approval required")
            with _exclusive_lock(args):
                client = _cli_client(spec, args)
                token = read_token_file(args.write_token_file)
                result = rollback_transaction(client, token, value["plan"], value["receipt"],
                                              rollback, args.approve_change_sha256, request=_bounded_request)
    except (ValueError, TypeError, RecursionError, UnicodeError, OSError, KeyError):
        print('{"schema":1,"status":"approval-invalid-or-state-unverified"}')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result.get("status") == "manual-recovery-required" else 0


if __name__ == "__main__":
    sys.exit(main())
