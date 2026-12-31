from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from dashboard.onboarding import build_review
from hotpot_common.app_registry import AppRegistry, RegistryApp
from scripts.generate_onboarding_artifacts import (
    LIMIT, create_bundle, main, verify_bundle, write_bundle,
)
from test_compose_scaffold import BASE, specification, effective_models
from test_compose_qnap_scaffold import QNAP_SOURCE, qnap_spec, allocation, models


def review(profile="standard-compose-lan", **changes):
    # Use the actual wizard's review serializer, not a parallel schema fixture.
    registry = AppRegistry((RegistryApp("other", "Other", "http://fixture", (), None, None, None),), "synthetic")
    value = build_review({
        "source": "manual", "discovered_id": "", "app_id": "fixture-app",
        "project": "fixture", "backend_service": "app", "profile": profile,
        "lan_port": "8121", "preserve_bookmarks": "yes",
    }, registry, {})
    value.update(changes)
    return value


def discovered_members():
    return [
        {"project": "fixture", "service": "app", "role": "backend", "snapshot_state": "reported running"},
        {"project": "fixture", "service": "worker", "role": "worker", "snapshot_state": "unknown"},
    ]


class ArtifactContractTests(unittest.TestCase):
    def test_standard_and_qnap_private_artifacts_and_supplied_models(self):
        for profile, source, spec, extras in (
            ("standard-compose-lan", BASE, specification(), {}),
            ("qnap-lan", QNAP_SOURCE, qnap_spec(), {"allocation": allocation(), "bridge_name": "br-fixture"}),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                bundle = create_bundle(review(profile), source, spec, **extras)
                out = Path(tmp) / "draft"
                write_bundle(bundle, out)
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
                for path in out.iterdir():
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertIn("worker:", (out / "candidate.compose.yaml").read_text())
                self.assertIn("schema_version = 2", (out / "standalone.registry.toml").read_text())
                report = json.loads((out / "review-report.json").read_text())
                self.assertEqual(report["status"], "draft-unvalidated")
                self.assertFalse(report["apply"])
                self.assertNotIn("/synthetic", json.dumps(report))
                if profile == "standard-compose-lan":
                    before, staged, after = effective_models(bundle.scaffold)
                    self.assertIn("staged.compose.yaml", bundle.files)
                    verified = verify_bundle(bundle, out, before, after, staged=staged)
                    with self.assertRaises(ValueError):
                        verify_bundle(bundle, out, before, after)
                else:
                    before, after = models(bundle.scaffold)
                    self.assertNotIn("staged.compose.yaml", bundle.files)
                    verified = verify_bundle(bundle, out, before, after)
                    with self.assertRaises(ValueError):
                        verify_bundle(bundle, out, before, after, staged={})
                self.assertEqual(verified["status"], "effective-model-validated")
                self.assertFalse(verified["runtime_verified"])
                self.assertFalse(verified["apply"])
                self.assertNotIn("/synthetic", json.dumps(verified))
                with self.assertRaises(FileExistsError):
                    write_bundle(bundle, out)

    def test_scope_refusals_and_discovered_members(self):
        lan = review()["lan"]
        deployment = review()["deployment"]
        failures = [
            {"schema": True}, {"profile": "mixed"}, {"artifact_type": "plan"}, {"status": "approved"},
            {"identity_source": "guess"}, {"public_access": "enabled"}, {"observed_protection": "verified"},
            {"registry_state": "registered"}, {"deployment": deployment | {"apply": True}},
            {"deployment": deployment | {"executable": 0}}, {"checks_required": []},
            {"application_id": "../fixture"}, {"backend": None}, {"members": None},
            {"lan": lan | {"existing_port": True}}, {"lan": lan | {"existing_port": 65536}},
            {"lan": lan | {"preserve_existing_address_and_port": False}},
            {"lan": lan | {"actual_address_verified": True}}, {"lan": lan | {"existing_port": 8120}},
            {"extra": "secret"}, {"members": discovered_members()},
        ]
        for changes in failures:
            with self.subTest(changes=list(changes)), self.assertRaises((ValueError, RuntimeError)):
                create_bundle(review(**changes), BASE, specification())
        for edits in ({"instance_id": "different"}, {"project": "different"}, {"backend": "different"},
                      {"profile": "mixed"}, {"public_ingress": "enabled"}):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                create_bundle(review(), BASE, specification() | edits)
        discovered = review(identity_source="discovered", members=discovered_members())
        self.assertEqual(create_bundle(discovered, BASE, specification()).profile, "standard-compose-lan")
        for extra in (
            discovered_members() + [discovered_members()[1]],
            discovered_members() + [{"project": "fixture", "service": "existing-core", "role": "core",
                                       "snapshot_state": "reported running"}],
            [discovered_members()[0], discovered_members()[1] | {"project": "other"}],
            [discovered_members()[0], discovered_members()[1] | {"snapshot_state": "verified"}],
            [discovered_members()[0]],
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                create_bundle(review(identity_source="discovered", members=extra), BASE, specification())
        for args in ({"bridge_name": "br-fixture"}, {"allocation": allocation()}):
            with self.assertRaises(ValueError):
                create_bundle(review(), BASE, specification(), **args)
            with self.assertRaises(ValueError):
                create_bundle(review("qnap-lan"), QNAP_SOURCE, qnap_spec(), **args)

    def test_stale_draft_and_private_modes(self):
        bundle = create_bundle(review(), BASE, specification())
        before, staged, after = effective_models(bundle.scaffold)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "draft"
            with self.assertRaises(ValueError):
                write_bundle(bundle, Path("/"))
            unsafe = Path(tmp) / "unsafe"
            unsafe.mkdir(mode=0o755)
            unsafe.chmod(0o755)
            with self.assertRaises(ValueError):
                write_bundle(bundle, unsafe / "draft")
            with self.assertRaises(ValueError):
                write_bundle(replace(bundle, files=bundle.files | {"../outside": b"bad"}), out)
            with self.assertRaises(ValueError):
                write_bundle(replace(bundle, profile="mixed"), out)
            write_bundle(bundle, out)
            extra = out / "extra.json"
            extra.write_text("{}")
            with self.assertRaises(ValueError):
                verify_bundle(bundle, out, before, after, staged=staged)
            extra.unlink()
            target = out / "candidate.compose.yaml"
            target.write_text("tampered")
            with self.assertRaises(ValueError):
                verify_bundle(bundle, out, before, after, staged=staged)
            target.write_bytes(bundle.files[target.name])
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                verify_bundle(bundle, out, before, after, staged=staged)
            target.chmod(0o600)
            out.chmod(0o755)
            with self.assertRaises(ValueError):
                verify_bundle(bundle, out, before, after, staged=staged)
            out.chmod(0o700)
            after["services"]["app"]["ports"] = before["services"]["app"]["ports"]
            with self.assertRaises(ValueError):
                verify_bundle(bundle, out, before, after, staged=staged)


class ArtifactCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def file(self, name, data):
        path = self.root / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        path.chmod(0o600)
        return path

    def args(self, profile="standard-compose-lan"):
        qnap = profile == "qnap-lan"
        args = ["--review", str(self.file("review.json", review(profile))),
                "--source", str(self.file("source.yaml", QNAP_SOURCE if qnap else BASE)),
                "--specification", str(self.file("spec.json", qnap_spec() if qnap else specification()))]
        if qnap:
            args += ["--allocation", str(self.file("allocation.json", allocation())),
                     "--bridge-name", "br-fixture"]
        return args

    def call(self, args):
        output = StringIO()
        with redirect_stdout(output):
            result = main(args)
        data = json.loads(output.getvalue())
        self.assertNotIn(str(self.root), output.getvalue())
        self.assertFalse(data["apply"])
        return result, data

    def test_actual_module_draft_and_cli_validation_both_profiles(self):
        for profile in ("standard-compose-lan", "qnap-lan"):
            args = self.args(profile)
            draft = self.root / profile
            code, report = self.call(["draft", *args, "--output", str(draft)])
            self.assertEqual(code, 0)
            self.assertEqual(report["status"], "draft-unvalidated")
            if profile == "standard-compose-lan":
                bundle = create_bundle(review(profile), BASE, specification())
                before, staged, after = effective_models(bundle.scaffold)
                staged_args = ["--staged-model", str(self.file("staged.json", staged))]
            else:
                bundle = create_bundle(review(profile), QNAP_SOURCE, qnap_spec(),
                                       allocation=allocation(), bridge_name="br-fixture")
                before, after = models(bundle.scaffold)
                staged_args = []
            validate = ["validate", *args, "--draft-dir", str(draft),
                        "--before-model", str(self.file("before.json", before)),
                        "--candidate-model", str(self.file("candidate.json", after)), *staged_args]
            code, report = self.call(validate)
            self.assertEqual(code, 0)
            self.assertEqual(report["status"], "effective-model-validated")
            self.assertFalse(report["runtime_verified"])
        # Real CLI module entry point, using only disposable files.
        args = self.args()
        completed = subprocess.run(
            [sys.executable, "-m", "scripts.generate_onboarding_artifacts", "draft", *args,
             "--output", str(self.root / "entrypoint")], capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(completed.stdout)["status"], "draft-unvalidated")

    def test_invalid_arguments_private_input_and_duplicate_json_refused(self):
        args = self.args()
        out = self.root / "draft"
        for bad in (["draft"], ["draft", *args], ["validate", *args],
                    ["draft", *args, "--output", str(out), "--draft-dir", str(out)]):
            self.assertEqual(self.call(bad)[0], 2)
        command = ["draft", *args, "--output", str(out)]
        source = self.root / "source.yaml"
        source.chmod(0o644)
        self.assertEqual(self.call(command)[0], 2)
        source.chmod(0o600)
        self.file("spec.json", '{"profile":"lan-only","profile":"mixed"}')
        self.assertEqual(self.call(command)[0], 2)
        self.file("spec.json", specification())
        self.file("source.yaml", "x" * (LIMIT + 1))
        self.assertEqual(self.call(command)[0], 2)
        self.file("source.yaml", BASE)
        source.unlink()
        source.symlink_to(self.root / "spec.json")
        self.assertEqual(self.call(command)[0], 2)
        source.unlink()
        os.mkfifo(source, 0o600)
        self.assertEqual(self.call(command)[0], 2)
        source.unlink()
        source.write_text(BASE)
        source.chmod(0o600)
        self.assertEqual(self.call(command)[0], 0)
        self.assertEqual(self.call(command)[0], 2)
        # Bounded read is rechecked after fstat even if the input grows.
        self.file("source.yaml", "x" * (LIMIT + 1))
        with patch("scripts.generate_onboarding_artifacts.os.fstat") as info:
            info.return_value.st_mode = 0o100600
            info.return_value.st_uid = os.geteuid()
            info.return_value.st_size = 0
            self.assertEqual(self.call(["draft", *args, "--output", str(self.root / "oversize")])[0], 2)


if __name__ == "__main__":
    unittest.main()
