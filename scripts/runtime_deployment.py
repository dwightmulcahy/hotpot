"""Injected, offline health-gated runtime transaction model.

No subprocesses or Docker commands are provided here. A production adapter
requires independently verified operator maintenance, Compose and health evidence.
"""
import hashlib
import json

from scripts.deployment_transaction import (
    TransactionError, validate_plan, _project, _hash,
)

MAX_SERVICES = 16
HEALTH_SECONDS = 30


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _image(value):
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise TransactionError("immutable image identity required")
    _hash(value[7:])


def _identity(value):
    if not isinstance(value, dict) or set(value) != {"image", "config_sha256"}:
        raise TransactionError("invalid service identity")
    _image(value["image"])
    _hash(value["config_sha256"])
    return value


def _services(services):
    if not isinstance(services, list) or not 1 <= len(services) <= MAX_SERVICES:
        raise TransactionError("invalid affected service list")
    names = []
    for entry in services:
        if not isinstance(entry, dict) or set(entry) != {"service", "before", "after"}:
            raise TransactionError("invalid service entry")
        names.append(_project(entry["service"]))
        before, after = _identity(entry["before"]), _identity(entry["after"])
        if before["image"] != after["image"]:
            raise TransactionError("image changes require a separate migration review")
        if before == after:
            raise TransactionError("unchanged affected service")
    if len(set(names)) != len(names):
        raise TransactionError("duplicate affected service")
    return names


def make_runtime_plan(file_plan, services, *, file_apply_digest, file_rollback_digest,
                      storage_compatible):
    validate_plan(file_plan)
    _services(services)
    if not file_plan["changes"]:
        raise TransactionError("file changes required")
    _hash(file_apply_digest)
    _hash(file_rollback_digest)
    if file_apply_digest == file_rollback_digest or storage_compatible is not True:
        raise TransactionError("separate rollback and storage compatibility approval required")
    body = {"schema": 1, "project": file_plan["project"],
            "file_plan_digest": file_plan["plan_digest"],
            "file_apply_digest": file_apply_digest, "file_rollback_digest": file_rollback_digest,
            "storage_compatible": True, "services": services}
    return {**body, "runtime_digest": _digest(body)}


def validate_runtime_plan(plan, file_plan):
    if not isinstance(plan, dict) or set(plan) != {
        "schema", "project", "file_plan_digest", "file_apply_digest", "file_rollback_digest",
        "storage_compatible", "services", "runtime_digest",
    }:
        raise TransactionError("invalid runtime plan")
    expected = make_runtime_plan(file_plan, plan["services"],
                                 file_apply_digest=plan["file_apply_digest"],
                                 file_rollback_digest=plan["file_rollback_digest"],
                                 storage_compatible=plan["storage_compatible"])
    if type(plan["schema"]) is not int or plan != expected:
        raise TransactionError("runtime plan mismatch")
    return plan


def _snapshot(runtime, project, names):
    observed = runtime.snapshot(project, tuple(names))
    if not isinstance(observed, dict) or set(observed) != set(names):
        raise TransactionError("runtime scope or inventory changed")
    identities = {}
    health = {}
    for name, current in observed.items():
        if not isinstance(current, dict) or set(current) != {"image", "config_sha256", "healthy"}:
            raise TransactionError("invalid runtime receipt")
        if type(current["healthy"]) is not bool:
            raise TransactionError("invalid health receipt")
        identities[name] = _identity({key: current[key] for key in ("image", "config_sha256")})
        health[name] = current["healthy"]
    return identities, health


def _expect(runtime, project, names, desired, *, healthy):
    identities, health = _snapshot(runtime, project, names)
    if identities != desired or any(not health[name] for name in healthy):
        raise TransactionError("runtime identity or health changed")


def _recreate(runtime, project, service, identity):
    # Structured method call for precisely the approved project and service.
    # No free-form argv, service discovery or volume deletion interface exists.
    if runtime.recreate(project, service, identity["image"]) is not True:
        raise TransactionError("recreate unsuccessful")
    if runtime.wait_healthy(project, service, HEALTH_SECONDS) is not True:
        raise TransactionError("health gate failed")


def rehearsal(runtime, plan, file_plan):
    validate_runtime_plan(plan, file_plan)
    names = _services(plan["services"])
    before = {item["service"]: item["before"] for item in plan["services"]}
    _expect(runtime, plan["project"], names, before, healthy=names)
    return {"status": "runtime-rehearsed", "runtime_digest": plan["runtime_digest"]}


def _recover(runtime, files, plan, file_plan, names, before, after):
    project = plan["project"]
    current, _ = _snapshot(runtime, project, names)
    if any(current[name] not in (before[name], after[name]) for name in names):
        raise TransactionError("unknown runtime state; manual recovery required")
    if files.rollback(file_plan, plan["file_rollback_digest"]) is not True:
        raise TransactionError("file rollback not verified")
    expected = dict(current)
    for name in reversed(names):
        if current[name] != before[name]:
            _recreate(runtime, project, name, before[name])
            expected[name] = before[name]
            _expect(runtime, project, names, expected, healthy=(name,))
    _expect(runtime, project, names, before, healthy=names)


def execute(runtime, files, plan, file_plan, *, approved_digest=None,
            exclusive_maintenance=False):
    """Execute only via injected adapters, with an explicit reviewed operation.

    Runtime adapter supplies trusted scope-specific snapshot/recreate/health
    receipts and a root-wide exclusive lock context. Files adapter performs
    checked apply/rollback using independently reviewed digest; adapters are
    trusted local implementation dependencies, never provided by JSON.
    """
    validate_runtime_plan(plan, file_plan)
    if approved_digest != plan["runtime_digest"] or exclusive_maintenance is not True:
        raise TransactionError("explicit runtime approval and maintenance required")
    names = _services(plan["services"])
    project = plan["project"]
    before = {item["service"]: item["before"] for item in plan["services"]}
    after = {item["service"]: item["after"] for item in plan["services"]}
    with runtime.locked(project):
        _expect(runtime, project, names, before, healthy=names)
        try:
            if files.apply(file_plan, plan["file_apply_digest"]) is not True:
                raise TransactionError("file stage not verified")
        except Exception:
            # A failed stage cannot certify what it wrote. Do not recreate.
            raise TransactionError("file staging failed; inspect retained backup") from None
        expected = dict(before)
        try:
            for name in names:
                _expect(runtime, project, names, expected, healthy=names)
                _recreate(runtime, project, name, after[name])
                expected[name] = after[name]
                _expect(runtime, project, names, expected, healthy=names)
        except Exception:
            try:
                _recover(runtime, files, plan, file_plan, names, before, after)
            except Exception:
                raise TransactionError("deployment failed; manual recovery required") from None
            raise TransactionError("deployment failed; original runtime restored") from None
    return {"status": "runtime-verified-by-adapter", "runtime_digest": plan["runtime_digest"]}
