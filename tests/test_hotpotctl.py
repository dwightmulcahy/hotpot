"""CLI integration with private disposable data and mocked local discovery."""
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import hotpotctl as cli


class CLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.root = root / "current"
        self.proposals = root / "proposed"
        self.root.mkdir(mode=0o700)
        self.proposals.mkdir(mode=0o700)
        (self.root / "compose.yaml").write_text("private-original")
        (self.proposals / "compose.yaml").write_text("private-proposal")
        (self.proposals / "registry.toml").write_text("private-registry")
        self.paths = ["--root", str(self.root), "--proposals", str(self.proposals)]
        self.plan_args = ["plan", *self.paths, "--project", "sample",
                          "--path", "compose.yaml", "--path", "registry.toml"]

    def invoke(self, args, data=None):
        out = StringIO()
        raw = b"" if data is None else data if isinstance(data, bytes) else json.dumps(data).encode()
        code = cli.main(args, stream=BytesIO(raw), output=out)
        text = out.getvalue()
        for secret in ("private-original", "private-proposal", "private-registry"):
            self.assertNotIn(secret, text)
        return code, text

    def call(self, args, data=None):
        code, result = self.invoke(args, data)
        return code, json.loads(result)

    def test_file_lifecycle(self):
        code, plan = self.call(self.plan_args)
        self.assertEqual(code, 0)
        self.assertEqual(plan["project"], "sample")
        self.assertEqual(self.call(["verify", "--root", str(self.root)], plan)[0], 1)
        self.assertFalse((self.root / cli.durable.PRIVATE).exists())
        _, review = self.call(["review", "--root", str(self.root)], plan)
        digest = review["approved_digest"]
        self.assertEqual(self.call(["apply", *self.paths, "--approved-digest", digest], plan)[0], 2)
        self.assertEqual(self.call(["apply", *self.paths, "--approved-digest", digest,
                                    "--exclusive-maintenance"], plan)[0], 0)
        self.assertEqual(self.call(["verify", "--root", str(self.root)], plan)[1]["runtime_verified"], False)
        _, review = self.call(["review", "--root", str(self.root), "--action", "rollback"], plan)
        self.assertEqual(self.call(["rollback", "--root", str(self.root),
                                    "--approved-digest", review["approved_digest"],
                                    "--exclusive-maintenance"], plan)[0], 0)
        self.assertEqual((self.root / "compose.yaml").read_text(), "private-original")
        self.assertFalse((self.root / "registry.toml").exists())

    def test_fail_closed(self):
        for args, data in [
            (["wrong"], None), (self.plan_args + ["--path", "compose.yaml"], None),
            (self.plan_args + ["--path", "missing.json"], None),
            (self.plan_args + ["--path", "../bad.yaml"], None),
            (["review", "--root", str(self.root)], b"{}"),
            (["audit"], b"x" * (cli.INPUT_LIMIT + 1)),
            (["audit"], b'{"schema":1,"schema":1}'),
            (["audit"], b"bad json"), (["discover"], None),
        ]:
            with self.subTest(args=args):
                self.assertEqual(self.call(args, data), (2, {"schema": 1, "status": "refused"}))

    def test_read_only_modes(self):
        with patch.object(cli.collect_docker_topology, "capture",
                          return_value={"schema": 1, "runtime": [], "networks": []}) as capture:
            self.assertEqual(self.call(["discover", "--authorize-local-docker-read"])[0], 0)
            capture.assert_called_once_with()
        for command in ("audit", "collect"):
            with patch.object(cli, command, return_value={"status": "verified"}) as fn:
                self.assertEqual(self.call([command], {"fixture": 1})[0], 0)
                fn.assert_called_once_with({"fixture": 1})
            with patch.object(cli, command, return_value={"status": "unverified"}):
                self.assertEqual(self.call([command], {})[0], 1)

    def test_human(self):
        code, report = self.invoke(["--human", *self.plan_args])
        self.assertEqual(code, 0)
        self.assertIn("Changes: 2", report)
        _, plan = self.call(self.plan_args)
        code, report = self.invoke(["--human", "review", "--root", str(self.root)], plan)
        self.assertEqual(code, 0)
        self.assertIn("approved_digest:", report)
