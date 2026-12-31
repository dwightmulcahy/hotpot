"""Operator-local Hotpot CLI: explicit file approval; no runtime mutation."""
import argparse
import json
import subprocess
import sys

from scripts import durable_deployment as durable
from scripts import collect_docker_topology
from scripts.audit_backend_exposure import audit
from scripts.collect_backend_exposure import collect
from scripts.deployment_transaction import (
    MAX_FILES, MAX_FILE_BYTES, TransactionError, fingerprint,
    make_plan, safe_relative, validate_plan,
)

INPUT_LIMIT = 256 * 1024


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise TransactionError("invalid command arguments")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TransactionError("duplicate JSON key")
        result[key] = value
    return result


def _input(stream):
    raw = stream.read(INPUT_LIMIT + 1)
    if len(raw) > INPUT_LIMIT:
        raise TransactionError("input exceeds limit")
    return json.loads(raw, object_pairs_hook=_unique)


def _files(root, paths, *, missing=False):
    if len(paths) > MAX_FILES or len(paths) != len(set(paths)):
        raise TransactionError("invalid file selection")
    result = {}
    with durable._directory(root) as fd:
        for path in paths:
            safe_relative(path)
            with durable._parent(fd, path) as (parent, name):
                data, _ = durable._read(parent, name, MAX_FILE_BYTES)
            if data is None and not missing:
                raise TransactionError("proposal file unavailable")
            result[path] = data
    return result


def _parser():
    parser = Parser(description=__doc__)
    parser.add_argument("--human", action="store_true",
                        help="summary only; default output is stable JSON")
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan")
    plan.add_argument("--root", required=True)
    plan.add_argument("--proposals", required=True)
    plan.add_argument("--project", required=True)
    plan.add_argument("--path", action="append", required=True)
    for command in ("review", "verify", "apply", "rollback"):
        item = sub.add_parser(command)
        item.add_argument("--root", required=True)
        if command == "review":
            item.add_argument("--action", choices=("apply", "rollback"), default="apply")
        if command == "apply":
            item.add_argument("--proposals", required=True)
        if command in ("apply", "rollback"):
            item.add_argument("--approved-digest", required=True)
            item.add_argument("--exclusive-maintenance", action="store_true")
    discover = sub.add_parser("discover")
    discover.add_argument("--authorize-local-docker-read", action="store_true")
    sub.add_parser("audit")
    sub.add_parser("collect")
    return parser


def _run(args, stream):
    command = args.command
    if command == "plan":
        originals = _files(args.root, args.path, missing=True)
        proposals = _files(args.proposals, args.path)
        return make_plan(args.project, originals, proposals), 0
    if command == "discover":
        if not args.authorize_local_docker_read:
            raise TransactionError("explicit local inspection required")
        return collect_docker_topology.capture(), 0
    data = _input(stream)
    if command in ("audit", "collect"):
        report = (audit if command == "audit" else collect)(data)
        return report, 0 if report["status"] == "verified" else 1
    plan = validate_plan(data)
    if command == "review":
        digest = durable.review(args.root, plan, action=args.action)
        return {"status": "reviewed", "action": args.action, "approved_digest": digest,
                "plan_digest": plan["plan_digest"]}, 0
    if command == "verify":
        actual = _files(args.root, [item["path"] for item in plan["changes"]], missing=True)
        matched = all(fingerprint(actual[item["path"]]) == item["after_sha256"]
                      for item in plan["changes"])
        return {"status": "config-matched" if matched else "config-drift",
                "plan_digest": plan["plan_digest"], "runtime_verified": False}, 0 if matched else 1
    if command == "apply":
        if not args.exclusive_maintenance:
            raise TransactionError("exclusive maintenance required")
        proposals = _files(args.proposals, [item["path"] for item in plan["changes"]])
        return durable.apply(args.root, plan, proposals, approved_digest=args.approved_digest,
                             exclusive_maintenance=True), 0
    return durable.rollback(args.root, plan, approved_digest=args.approved_digest,
                            exclusive_maintenance=args.exclusive_maintenance), 0


def main(argv=None, *, stream=None, output=None):
    stream = sys.stdin.buffer if stream is None else stream
    output = sys.stdout if output is None else output
    try:
        args = _parser().parse_args(argv)
        result, code = _run(args, stream)
    except (TransactionError, ValueError, TypeError, KeyError, OSError,
            RecursionError, OverflowError, subprocess.TimeoutExpired):
        print('{"schema":1,"status":"refused"}', file=output)
        return 2
    if args.human:
        print("Hotpot: " + result.get("status", "ready"), file=output)
        for key in ("plan_digest", "approved_digest"):
            if key in result:
                print(key + ": " + result[key], file=output)
        if "changes" in result:
            print("Changes: " + str(len(result["changes"])), file=output)
    else:
        print(json.dumps({"schema": 1, **result}, sort_keys=True, allow_nan=False), file=output)
    return code


if __name__ == "__main__":
    sys.exit(main())
