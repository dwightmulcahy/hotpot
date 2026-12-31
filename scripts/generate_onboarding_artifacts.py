"""Operator-local onboarding artifacts; no Docker, shell, apply or live access."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from hotpot_common.app_registry import parse_app_registry
from .compose_scaffold import generate_scaffold, validate_scaffold
from .compose_qnap_scaffold import generate_qnap_scaffold, validate_qnap_scaffold
from .compose_port_transfer import LIMIT, TransferError


MODEL_LIMIT = 2 * 1024 * 1024
REVIEW_FIELDS = {"schema", "artifact_type", "status", "application_id", "identity_source",
                 "registry_state", "profile", "backend", "members", "lan", "public_access",
                 "observed_protection", "checks_required", "deployment"}
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PROFILES = ("standard-compose-lan", "qnap-lan")


def _object(value, fields):
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("invalid reviewed artifact shape")
    return value


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON field")
        value[key] = item
    return value


def _json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def _identifier(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid reviewed identity")
    return value


def _review_scope(review, specification):
    _object(review, REVIEW_FIELDS)
    if (type(review["schema"]) is not int or review["schema"] != 1
            or review["artifact_type"] != "hotpot-onboarding-review"
            or review["status"] != "operator-review-required"
            or review["public_access"] != "not requested"
            or review["observed_protection"] != "unverified"
            or review["profile"] not in PROFILES
            or review["registry_state"] != "not registered"
            or review["identity_source"] not in ("manual", "discovered")):
        raise ValueError("review is not an unregistered LAN-only scaffold request")
    deployment = _object(review["deployment"], {"compose_generated", "apply", "executable", "reason"})
    if any(deployment[key] is not False for key in ("compose_generated", "apply", "executable")) or not isinstance(deployment["reason"], str):
        raise ValueError("review must be nonexecutable")
    checks = review["checks_required"]
    if not isinstance(checks, list) or not checks or len(checks) > 32 or any(not isinstance(item, str) or len(item) > 1024 for item in checks):
        raise ValueError("missing reviewed operator checks")
    ident = _identifier(review["application_id"], ID)
    backend = _object(review["backend"], {"project", "service"})
    project, service = _identifier(backend["project"], NAME), _identifier(backend["service"], NAME)
    lan = _object(review["lan"], {"existing_port", "preserve_existing_address_and_port", "actual_address_verified"})
    if (lan["preserve_existing_address_and_port"] is not True or lan["actual_address_verified"] is not False
            or type(lan["existing_port"]) is not int or not 1 <= lan["existing_port"] <= 65535):
        raise ValueError("review must preserve explicitly selected existing bookmark")
    if (not isinstance(specification, dict) or specification.get("profile") != "lan-only"
            or specification.get("public_ingress") != "disabled"
            or (specification.get("instance_id"), specification.get("project"), specification.get("backend")) !=
               (ident, project, service)):
        raise ValueError("generator specification differs from review scope")
    members = review["members"]
    if not isinstance(members, list) or len(members) > 128:
        raise ValueError("invalid reviewed member inventory")
    if review["identity_source"] == "manual":
        if members:
            raise ValueError("manual identity must not assert discovered membership")
    else:
        # New same-project scaffold only: don't create a second core or guess
        # cross-project, ambiguous, or unclassified service relationships.
        seen, workers, backends = set(), set(), []
        for item in members:
            _object(item, {"project", "service", "role", "snapshot_state"})
            member_service = _identifier(item["service"], NAME)
            if (item["project"] != project or member_service in seen
                    or item["snapshot_state"] not in ("reported running", "reported stopped", "unknown")):
                raise ValueError("ambiguous or unsupported discovered membership")
            seen.add(member_service)
            if item["role"] == "backend":
                backends.append(member_service)
            elif item["role"] in ("worker", "dependency"):
                workers.add(member_service)
            else:
                raise ValueError("existing core or unsupported discovered role")
        if backends != [service] or workers != set(specification.get("workers", [])):
            raise ValueError("reviewed backend/worker identities differ")
    return review["profile"], lan["existing_port"]


@dataclass(frozen=True)
class Bundle:
    profile: str
    scaffold: object = field(repr=False)
    files: dict[str, bytes] = field(repr=False)


def create_bundle(review, source, specification, *, allocation=None, bridge_name=None):
    profile, port = _review_scope(review, specification)
    if profile == "standard-compose-lan":
        if allocation is not None or bridge_name is not None:
            raise ValueError("QNAP allocation options not allowed for standard profile")
        plan = generate_scaffold(source, specification)
        actual_port = plan.transfer.bindings[0][1]
        files = {"staged.compose.yaml": plan.staged_source.encode("utf-8")}
    else:
        if allocation is None or bridge_name is None:
            raise ValueError("QNAP profile requires explicit allocation and bridge")
        plan = generate_qnap_scaffold(source, specification, allocation, bridge_name)
        actual_port = plan.binding[1]
        files = {}
    if actual_port != port:
        raise ValueError("source bookmark differs from reviewed LAN port")
    parse_app_registry(plan.registry)
    files.update({"candidate.compose.yaml": plan.candidate.encode("utf-8"),
                  "standalone.registry.toml": plan.registry.encode("utf-8")})
    report = {
        "schema": 1, "status": "draft-unvalidated", "profile": profile,
        "public_ingress": "disabled", "apply": False, "runtime_verified": False,
        "artifact_sha256": {name: sha256(data).hexdigest() for name, data in files.items()},
        "review_sha256": sha256(_json(review)).hexdigest(),
        "source_sha256": sha256(source.encode("utf-8")).hexdigest(),
        "specification_sha256": sha256(_json(specification)).hexdigest(),
        "allocation_sha256": sha256(_json(allocation)).hexdigest() if allocation is not None else None,
        "bridge_sha256": sha256(bridge_name.encode("utf-8")).hexdigest() if bridge_name is not None else None,
        "summary": plan.redacted_summary,
    }
    # Report is written last; partial output must not appear complete.
    files["review-report.json"] = _json(report)
    return Bundle(profile, plan, files)


def _private(details, *, directory=False):
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not expected(details.st_mode) or details.st_uid != os.geteuid()
            or stat.S_IMODE(details.st_mode) & 0o077):
        raise ValueError("private owner-only local file or directory required")


def _read(path, *, limit=LIMIT, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        details = os.fstat(stream.fileno())
        _private(details)
        if details.st_size > limit:
            raise ValueError("input is too large")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input is too large")
    return data


def _read_json(path, *, limit=LIMIT):
    return json.loads(_read(path, limit=limit), object_pairs_hook=_unique)


def _directory(path, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
    try:
        _private(os.fstat(fd), directory=True)
    except Exception:
        os.close(fd)
        raise
    return fd


def _artifact_names(bundle):
    names = {"candidate.compose.yaml", "standalone.registry.toml", "review-report.json"}
    if bundle.profile == "standard-compose-lan":
        names.add("staged.compose.yaml")
    elif bundle.profile != "qnap-lan":
        raise ValueError("unknown draft profile")
    if set(bundle.files) != names or any(not isinstance(data, bytes) or len(data) > MODEL_LIMIT
                                          for data in bundle.files.values()):
        raise ValueError("invalid draft artifact set")
    return sorted(names - {"review-report.json"}) + ["review-report.json"]


def write_bundle(bundle, output):
    """Write fixed draft names to a newly created private directory only."""
    names = _artifact_names(bundle)
    output = Path(output)
    if output.name in ("", ".", ".."):
        raise ValueError("new output directory name required")
    parent = _directory(output.parent)
    try:
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
        fd = _directory(output.name, dir_fd=parent)
        try:
            for name in names:
                target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=fd)
                with os.fdopen(target, "wb") as stream:
                    stream.write(bundle.files[name])
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def verify_bundle(bundle, draft_dir, before, candidate, *, staged=None):
    """Validate supplied effective models and unchanged private draft artifacts."""
    names = _artifact_names(bundle)
    fd = _directory(draft_dir)
    try:
        if set(os.listdir(fd)) != set(names):
            raise ValueError("draft artifact set differs")
        for name, data in bundle.files.items():
            if _read(name, limit=MODEL_LIMIT, dir_fd=fd) != data:
                raise ValueError("draft artifact changed")
    finally:
        os.close(fd)
    if bundle.profile == "standard-compose-lan":
        if staged is None:
            raise ValueError("standard profile requires staged effective model")
        report = validate_scaffold(bundle.scaffold, before, staged, candidate)
    else:
        if staged is not None:
            raise ValueError("QNAP profile has no staged bridge model")
        report = validate_qnap_scaffold(bundle.scaffold, before, candidate)
    return {"schema": 1, "status": report["status"], "profile": bundle.profile,
            "public_ingress": "disabled", "apply": False, "runtime_verified": False,
            "artifact_sha256": {name: sha256(data).hexdigest()
                                for name, data in bundle.files.items()},
            "summary": report}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid CLI arguments")


def main(argv=None):
    parser = _Parser(description=__doc__)
    parser.add_argument("mode", choices=("draft", "validate"))
    for item in ("review", "source", "specification"):
        parser.add_argument("--" + item, type=Path, required=True)
    for item in ("allocation", "output", "draft-dir", "before-model", "staged-model", "candidate-model"):
        parser.add_argument("--" + item, type=Path)
    parser.add_argument("--bridge-name")
    try:
        args = parser.parse_args(argv)
        if args.mode == "draft":
            if args.output is None or any(item is not None for item in
                    (args.draft_dir, args.before_model, args.staged_model, args.candidate_model)):
                raise ValueError("draft requires only a new output directory")
        elif args.output is not None or any(item is None for item in
                (args.draft_dir, args.before_model, args.candidate_model)):
            raise ValueError("validation requires the existing draft and effective models")
        review = _read_json(args.review)
        source = _read(args.source).decode("utf-8")
        specification = _read_json(args.specification)
        allocation = _read_json(args.allocation) if args.allocation is not None else None
        bundle = create_bundle(review, source, specification, allocation=allocation,
                               bridge_name=args.bridge_name)
        if args.mode == "draft":
            write_bundle(bundle, args.output)
            result = {"schema": 1, "status": "draft-unvalidated", "profile": bundle.profile,
                      "files_created": len(bundle.files), "apply": False}
        else:
            result = verify_bundle(
                bundle, args.draft_dir,
                _read_json(args.before_model, limit=MODEL_LIMIT),
                _read_json(args.candidate_model, limit=MODEL_LIMIT),
                staged=_read_json(args.staged_model, limit=MODEL_LIMIT) if args.staged_model is not None else None,
            )
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RuntimeError, RecursionError, OverflowError, TransferError):
        print('{"schema":1,"status":"refused","apply":false}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
