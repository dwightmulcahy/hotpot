"""Enforce 95% coverage on changed Python production statements.

Compare exact Git objects, including edits in renamed files, against coverage.py
JSON generated from the same checkout. Exit nonzero on missing evidence.
"""
import argparse
import difflib
import json
import subprocess
import sys
from pathlib import PurePosixPath

ROOTS = {"hotpot", "dashboard", "scripts", "hotpot_common"}


def production(path):
    parts = PurePosixPath(path).parts
    return path == "sitecustomize.py" or bool(parts and parts[0] in ROOTS and path.endswith(".py"))


def git(*args):
    return subprocess.check_output(["git", *args])


def changed_lines(before, after):
    """Return 1-based added/replaced lines; deletions have no target lines."""
    return {
        line
        for tag, _, _, start, stop in difflib.SequenceMatcher(
            None, before.splitlines(), after.splitlines(), autojunk=False
        ).get_opcodes()
        if tag in {"replace", "insert"}
        for line in range(start + 1, stop + 1)
    }


def changes(base):
    # Reject a stale, unrelated base rather than quietly undercounting changes.
    git("merge-base", "--is-ancestor", base, "HEAD")
    fields = git("diff", "--name-status", "-z", "--find-renames", base, "HEAD").decode().split("\0")
    if fields.pop() != "":
        raise ValueError("invalid Git diff output")
    result = {}
    entries = iter(fields)
    for status in entries:
        old = next(entries)
        if status.startswith(("R", "C")):
            new = next(entries)
        else:
            new = old
        if status.startswith("D") or not production(new):
            continue
        before = b"" if status.startswith(("A", "C")) or not production(old) else git("show", f"{base}:{old}")
        after = git("show", f"HEAD:{new}")
        lines = changed_lines(before, after)
        if lines:
            result[new] = lines
    return result


def line_set(data, name):
    values = data[name]
    if not isinstance(values, list) or any(type(n) is not int or n < 1 for n in values):
        raise ValueError(f"invalid {name} data")
    return set(values)


def evaluate(modified, report):
    files = report["files"]
    covered = total = 0
    gaps = {}
    for path, lines in sorted(modified.items()):
        data = files[path]  # No missing-file fallback.
        hit = line_set(data, "executed_lines")
        miss = line_set(data, "missing_lines")
        excluded = line_set(data, "excluded_lines")
        if hit & miss or len(hit | miss) != data["summary"]["num_statements"]:
            raise ValueError(f"inconsistent coverage evidence: {path}")
        # A newly changed excluded line cannot erase an uncovered statement.
        if lines & excluded:
            raise ValueError(f"changed excluded lines: {path}")
        relevant = lines & (hit | miss)
        covered += len(relevant & hit)
        total += len(relevant)
        if relevant & miss:
            gaps[path] = sorted(relevant & miss)
    return covered, total, gaps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    try:
        # Accept only immutable SHAs; never let an argument act as a Git option.
        if len(args.base) != 40 or any(c not in "0123456789abcdef" for c in args.base):
            raise ValueError("base must be an exact 40-character commit SHA")
        with open(args.report, encoding="utf-8") as stream:
            report = json.load(stream)
        covered, total, gaps = evaluate(changes(args.base), report)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.CalledProcessError) as exc:
        print(f"Changed-line coverage evidence unavailable: {exc}", file=sys.stderr)
        return 1
    for path, lines in gaps.items():
        print(f"{path}: uncovered changed statements: {lines}")
    if not total:
        print("No changed executable Python production statements.")
    else:
        print(f"Changed production coverage: {covered}/{total} ({100 * covered / total:.2f}%)")
    return int(covered * 100 < total * 95)


if __name__ == "__main__":
    sys.exit(main())
