import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "changed_coverage", Path(__file__).resolve().parents[1] / ".github/scripts/changed_coverage.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def report(hit, miss, excluded=()):
    return {"files": {"hotpot/example.py": {
        "executed_lines": list(hit), "missing_lines": list(miss),
        "excluded_lines": list(excluded),
        "summary": {"num_statements": len(hit) + len(miss)},
    }}}


class ChangedCoverageTests(unittest.TestCase):
    def test_production_scope(self):
        for path in ("hotpot/main.py", "dashboard/main.py", "scripts/cli.py",
                     "hotpot_common/app_registry.py", "sitecustomize.py"):
            self.assertTrue(gate.production(path), path)
        for path in ("tests/test_a.py", ".github/scripts/changed_coverage.py", "README.md"):
            self.assertFalse(gate.production(path), path)

    def test_line_mapping(self):
        self.assertEqual(gate.changed_lines(b"a\nb\nc\n", b"a\nreplaced\nc\nadded\n"), {2, 4})
        self.assertEqual(gate.changed_lines(b"a\nb\n", b"a\n"), set())

    def test_renamed_edit_and_new_file(self):
        def fake_git(*args):
            return {
                ("merge-base", "--is-ancestor", "base", "HEAD"): b"",
                ("diff", "--name-status", "-z", "--find-renames", "base", "HEAD"):
                    b"R090\0hotpot/old.py\0hotpot/new.py\0A\0scripts/new.py\0M\0tests/test_a.py\0D\0dashboard/deleted.py\0",
                ("show", "base:hotpot/old.py"): b"a\nb\n",
                ("show", "HEAD:hotpot/new.py"): b"a\nc\n",
                ("show", "HEAD:scripts/new.py"): b"a\n",
            }[args]
        with patch.object(gate, "git", side_effect=fake_git):
            self.assertEqual(gate.changes("base"), {"hotpot/new.py": {2}, "scripts/new.py": {1}})

    def test_coverage_threshold_and_unchanged_lines(self):
        hit, total, gaps = gate.evaluate(
            {"hotpot/example.py": set(range(1, 21)) | {100}},
            report(range(1, 20), [20, 99])
        )
        self.assertEqual((hit, total, gaps), (19, 20, {"hotpot/example.py": [20]}))
        self.assertGreaterEqual(hit * 100, total * 95)
        hit, total, _ = gate.evaluate({"hotpot/example.py": {1, 20}}, report([1], [20]))
        self.assertLess(hit * 100, total * 95)
        self.assertEqual(gate.evaluate({}, {"files": {}}), (0, 0, {}))

    def test_fail_closed(self):
        modified = {"hotpot/example.py": {1}}
        with self.assertRaises(KeyError):
            gate.evaluate(modified, {"files": {}})
        with self.assertRaises(ValueError):
            gate.evaluate(modified, report([], [], [1]))
        with self.assertRaises(ValueError):
            gate.evaluate(modified, report([1], [1]))
        with self.assertRaises(ValueError):
            gate.evaluate(modified, report([True], []))


if __name__ == "__main__":
    unittest.main()
