"""Generated LAN scaffold activation review and injected health orchestration only."""
import argparse
import hashlib
import ipaddress
import json
import re
import sys

from scripts.compose_scaffold import generate_scaffold, validate_scaffold, TransferError

LIMIT = 2 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}")


class ActivationError(ValueError):
    pass


class JournalError(ActivationError):
    pass


def _digest(value):
    if isinstance(value, str):
        raw = value.encode()
    else:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _hex(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ActivationError("immutable identity required")
    return value


def _image(value):
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise ActivationError("immutable image identity required")
    _hex(value[7:])
    return value


def _bindings(value):
    if not isinstance(value, list) or len(value) > 32:
        raise ActivationError("invalid binding list")
    result = []
    for binding in value:
        if not isinstance(binding, list) or len(binding) != 3:
            raise ActivationError("invalid runtime binding")
        address, port, target = binding
        try:
            valid = isinstance(address, str) and str(ipaddress.ip_address(address)) == address and "%" not in address
        except ValueError:
            valid = False
        if not valid:
            raise ActivationError("invalid runtime address")
        if any(type(n) is not int or not 1 <= n <= 65535 for n in (port, target)):
            raise ActivationError("invalid runtime port")
        result.append((address, port, target))
    if len(set(result)) != len(result):
        raise ActivationError("duplicate runtime binding")
    return [list(binding) for binding in sorted(result)]


def _snapshot(data, names):
    if not isinstance(data, dict) or set(data) != set(names) or len(data) > 32:
        raise ActivationError("unexpected project service scope")
    ids = set()
    result = {}
    for name, record in data.items():
        if not isinstance(record, dict) or set(record) != {"id", "image", "config", "healthy", "bindings"}:
            raise ActivationError("invalid service receipt")
        ident = _hex(record["id"])
        if ident in ids or type(record["healthy"]) is not bool:
            raise ActivationError("invalid service identity or health")
        ids.add(ident)
        result[name] = {"id": ident, "image": _image(record["image"]),
                        "config": _hex(record["config"]), "healthy": record["healthy"],
                        "bindings": _bindings(record["bindings"])}
    return result


def _expected(record, *, image, config, bindings, require_health=True):
    if (record["image"] != image or record["config"] != config or record["bindings"] != bindings or
            (require_health and not record["healthy"])):
        raise ActivationError("runtime config, image, binding or health mismatch")


def make_plan(bundle):
    """Regenerate the exact #121 candidate; all runtime evidence remains supplied, not observed."""
    if not isinstance(bundle, dict) or set(bundle) != {
            "source", "spec", "models", "before", "original_hashes", "candidate_hashes", "proxy_image",
            "firewall_receipt", "mount_receipt", "file_apply_digest", "file_rollback_digest"}:
        raise ActivationError("invalid activation bundle")
    try:
        scaffold = generate_scaffold(bundle["source"], bundle["spec"])
        models = bundle["models"]
        if not isinstance(models, list) or len(models) != 3:
            raise ActivationError("three effective models required")
        validate_scaffold(scaffold, *models)
        spec = scaffold.spec
        backend, proxy = spec["backend"], spec["proxy"]
        if models[2]["services"][backend].get("ports"):
            raise ActivationError("backend retains a published port")
        names = set(models[0]["services"])
        before = _snapshot(bundle["before"], names)
        if any(not record["healthy"] for record in before.values()):
            raise ActivationError("all original services must be healthy")
        address, port = scaffold.transfer.bindings[0]
        if before[backend]["bindings"] != [[address, port, spec["backend_port"]]]:
            raise ActivationError("installed backend bookmark mismatch")
        if any(binding[1] == port for name, record in before.items() if name != backend
               for binding in record["bindings"]):
            raise ActivationError("conflicting existing project publication")
        if bundle["original_hashes"] != {name: record["config"] for name, record in before.items()}:
            raise ActivationError("original effective hash mismatch")
        hashes = bundle["candidate_hashes"]
        if not isinstance(hashes, dict) or set(hashes) != names | {proxy}:
            raise ActivationError("candidate hash scope mismatch")
        for name, value in hashes.items():
            _hex(value)
            if name in names and (value == before[name]["config"]) == (name == backend):
                raise ActivationError("affected service hash mismatch")
        for key in ("firewall_receipt", "mount_receipt", "file_apply_digest", "file_rollback_digest"):
            _hex(bundle[key])
        if bundle["file_apply_digest"] == bundle["file_rollback_digest"]:
            raise ActivationError("separate file rollback approval required")
        plan = {"schema": 1, "project": spec["project"], "backend": backend, "proxy": proxy,
                "before": before, "backend_config": hashes[backend], "proxy_config": hashes[proxy],
                "proxy_image": _image(bundle["proxy_image"]), "proxy_image_reference": spec["image"],
                "proxy_binding": [[address, port, spec["proxy_port"]]],
                "source_sha256": _digest(bundle["source"]), "candidate_sha256": _digest(scaffold.candidate),
                "registry_sha256": _digest(scaffold.registry), "effective_sha256": _digest(models),
                **{key: bundle[key] for key in ("firewall_receipt", "mount_receipt",
                                               "file_apply_digest", "file_rollback_digest")}}
        return {**plan, "activation_digest": _digest(plan)}, scaffold
    except (TransferError, KeyError, TypeError, RecursionError, OverflowError):
        raise ActivationError("scaffold activation validation refused") from None


def _unchanged(plan, observed):
    for name, record in plan["before"].items():
        if name != plan["backend"] and observed[name] != record:
            raise ActivationError("worker or unrelated service changed")


def _backend(plan, observed, *, after, require_health=True):
    backend = plan["backend"]
    original = plan["before"][backend]
    record = observed[backend]
    _expected(record, image=original["image"],
              config=plan["backend_config"] if after else original["config"],
              bindings=[] if after else original["bindings"], require_health=require_health)
    if after and record["id"] == original["id"]:
        raise ActivationError("backend recreation identity not established")


def _proxy(plan, observed, proxy_id, *, require_health=True):
    record = observed[plan["proxy"]]
    if record["id"] != proxy_id or proxy_id in {entry["id"] for entry in plan["before"].values()}:
        raise ActivationError("exact new proxy container identity required")
    _expected(record, image=plan["proxy_image"], config=plan["proxy_config"],
              bindings=plan["proxy_binding"], require_health=require_health)


def verify(bundle, data, proxy_id):
    plan, _ = make_plan(bundle)
    observed = _snapshot(data, set(plan["before"]) | {plan["proxy"]})
    _unchanged(plan, observed)
    _backend(plan, observed, after=True)
    _proxy(plan, observed, _hex(proxy_id))
    return {"status": "supplied-runtime-matched", "activation_digest": plan["activation_digest"],
            "physical_isolation_verified": False}


PHASES = ("started", "stage-intent", "backend-intent", "backend-denied", "proxy-launch-intent",
          "proxy-created", "complete")
RECOVERY = ("rollback-intent", "proxy-removed", "files-restored", "rolled-back")


def review_journal(entries, activation_digest):
    """Review supplied digest-bound phase receipts; never resume or mutate."""
    _hex(activation_digest)
    if not isinstance(entries, list) or len(entries) > 16:
        raise ActivationError("invalid journal receipt")
    names = []
    proxy_id = None
    for item in entries:
        if (not isinstance(item, dict) or set(item) != {"activation_digest", "phase", "proxy_id"} or
                item["activation_digest"] != activation_digest or not isinstance(item["phase"], str)):
            raise ActivationError("invalid journal receipt")
        phase = item["phase"]
        if phase == "proxy-created":
            proxy_id = _hex(item["proxy_id"])
        elif phase == "complete":
            if proxy_id is None or item["proxy_id"] != proxy_id:
                raise ActivationError("invalid completion identity")
        elif item["proxy_id"] is not None:
            raise ActivationError("unexpected journal container identity")
        names.append(phase)
    entries = names
    if not entries:
        return {"status": "not-started", "automatic_resume": False}
    if entries == list(PHASES):
        return {"status": "completed-receipt", "automatic_resume": False}
    manual = entries[-1] == "manual-recovery"
    core = entries[:-1] if manual else entries
    if "rollback-intent" in core:
        split = core.index("rollback-intent")
        first, recovery = core[:split], core[split:]
        if len(first) < 3 or first != list(PHASES[:len(first)]) or first[-1] == "complete" or recovery != list(RECOVERY[:len(recovery)]):
            raise ActivationError("invalid journal sequence")
        if recovery == list(RECOVERY) and not manual:
            return {"status": "rollback-receipt", "automatic_resume": False}
    elif not core or core != list(PHASES[:len(core)]) or core[-1] == "complete":
        raise ActivationError("invalid journal sequence")
    return {"status": "manual-recovery" if manual else "interrupted", "automatic_resume": False}


def _record(journal, plan, phase, proxy_id=None):
    try:
        if journal.record(plan["activation_digest"], phase, proxy_id) is not True:
            raise JournalError("journal not durable")
    except Exception:
        raise JournalError("journal unavailable; manual recovery required") from None


def _recover(plan, files, runtime, journal, proxy_id):
    project, backend, proxy = plan["project"], plan["backend"], plan["proxy"]
    _record(journal, plan, "rollback-intent")
    data = runtime.snapshot(project)
    present = isinstance(data, dict) and proxy in data
    current = _snapshot(data, set(plan["before"]) | ({proxy} if present else set()))
    _unchanged(plan, current)
    after = current[backend]["config"] == plan["backend_config"]
    _backend(plan, current, after=after, require_health=False)
    if present:
        if proxy_id is None:
            raise ActivationError("unidentified new proxy; manual recovery required")
        _proxy(plan, current, proxy_id, require_health=False)
        if runtime.remove_exact_new_proxy(project, proxy, proxy_id) is not True:
            raise ActivationError("exact proxy removal not verified")
    _record(journal, plan, "proxy-removed")
    current = _snapshot(runtime.snapshot(project), plan["before"])
    _unchanged(plan, current)
    _backend(plan, current, after=after, require_health=False)
    if files.rollback(plan, plan["file_rollback_digest"]) is not True:
        raise ActivationError("file rollback not verified")
    _record(journal, plan, "files-restored")
    if after:
        if runtime.recreate_backend(project, backend, plan["before"][backend]["image"]) is not True:
            raise ActivationError("backend rollback failed")
        if runtime.wait_healthy(project, backend, 30) is not True:
            raise ActivationError("backend rollback unhealthy")
    current = _snapshot(runtime.snapshot(project), plan["before"])
    _unchanged(plan, current)
    _backend(plan, current, after=False)
    _record(journal, plan, "rolled-back")


def execute(bundle, files, runtime, journal, *, approved_digest, exclusive_maintenance=False):
    """Injected trusted adapter contract; no production Docker implementation."""
    plan, scaffold = make_plan(bundle)
    if approved_digest != plan["activation_digest"] or exclusive_maintenance is not True:
        raise ActivationError("explicit activation and maintenance approval required")
    project, backend, proxy = plan["project"], plan["backend"], plan["proxy"]
    proxy_id = None
    with runtime.locked(project):
        if _snapshot(runtime.snapshot(project), plan["before"]) != plan["before"] or runtime.preflight(plan) is not True:
            raise ActivationError("stale installed state or incomplete approvals")
        _record(journal, plan, "started")
        _record(journal, plan, "stage-intent")
        try:
            if files.stage_candidate(plan, scaffold.candidate, plan["file_apply_digest"]) is not True:
                raise ActivationError("candidate stage not verified")
        except Exception:
            _record(journal, plan, "manual-recovery")
            raise ActivationError("file stage uncertain; manual recovery required") from None
        try:
            _record(journal, plan, "backend-intent")
            if runtime.recreate_backend(project, backend, plan["before"][backend]["image"]) is not True:
                raise ActivationError("backend recreation failed")
            if runtime.wait_healthy(project, backend, 30) is not True:
                raise ActivationError("backend health gate failed")
            current = _snapshot(runtime.snapshot(project), plan["before"])
            _unchanged(plan, current)
            _backend(plan, current, after=True)
            if runtime.backend_ports_denied(plan) is not True or runtime.preflight(plan) is not True:
                raise ActivationError("backend denial or proxy readiness not verified")
            _record(journal, plan, "backend-denied")
            _record(journal, plan, "proxy-launch-intent")
            proxy_id = _hex(runtime.launch_exact_proxy(project, proxy, plan["proxy_image"]))
            _record(journal, plan, "proxy-created", proxy_id)
            if runtime.wait_healthy(project, proxy, 30) is not True:
                raise ActivationError("proxy health gate failed")
            verify(bundle, runtime.snapshot(project), proxy_id)
            if runtime.ingress_verified(plan) is not True:
                raise ActivationError("independent ingress verification missing")
            _record(journal, plan, "complete", proxy_id)
        except JournalError:
            raise
        except Exception:
            try:
                _recover(plan, files, runtime, journal, proxy_id)
            except Exception:
                _record(journal, plan, "manual-recovery")
                raise ActivationError("activation failed; manual recovery required") from None
            raise ActivationError("activation failed; original service state restored") from None
    return {"status": "verified-by-injected-adapter", "activation_digest": plan["activation_digest"]}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ActivationError("duplicate JSON key")
        result[key] = value
    return result


def main(argv=None, *, stream=None, output=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "verify", "review-journal"))
    args = parser.parse_args(argv)
    stream = sys.stdin.buffer if stream is None else stream
    output = sys.stdout if output is None else output
    try:
        raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ActivationError("input limit")
        value = json.loads(raw, object_pairs_hook=_unique)
        if args.command == "plan":
            result = make_plan(value)[0]
        elif args.command == "verify":
            if not isinstance(value, dict) or set(value) != {"bundle", "observed", "proxy_id"}:
                raise ActivationError("invalid verification input")
            result = verify(value["bundle"], value["observed"], value["proxy_id"])
        else:
            if not isinstance(value, dict) or set(value) != {"bundle", "entries"}:
                raise ActivationError("invalid journal input")
            result = review_journal(value["entries"], make_plan(value["bundle"])[0]["activation_digest"])
    except (ValueError, TypeError, KeyError, OSError, RecursionError, OverflowError):
        print('{"schema":1,"status":"refused"}', file=output)
        return 2
    print(json.dumps({"schema": 1, **result}, sort_keys=True), file=output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
