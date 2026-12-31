"""CI-only real Compose parser rehearsal using hard-coded synthetic fixtures."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

# Run as python tests/check_compose_port_transfer.py.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.compose_port_transfer import TransferError, generate, validate_effective
from test_compose_port_transfer import SOURCE

RESOURCE_OVERLAY = """services:
  app:
    mem_limit: 256m
  worker:
    cpus: 0.5
    mem_limit: 128m
"""
PORT_OVERLAY = """services:
  app:
    ports:
      - "192.0.2.10:8121:8080"
"""
APPEND_ONLY = """services:
  app:
    ports: []
  edge:
    ports:
      - "192.0.2.10:8121:18081"
"""


def effective(root, *files):
    args = ["docker", "compose", "--project-name", "hotpot-port-fixture",
            "--project-directory", str(root), "--env-file", "/dev/null"]
    for path in files:
        args += ["-f", str(root / path)]
    args += ["config", "--format", "json"]
    run = subprocess.run(args, cwd=root, env={"PATH": os.environ.get("PATH", os.defpath),
                                             "LC_ALL": "C"},
                         capture_output=True, check=False, timeout=30)
    if run.returncode:
        raise SystemExit("synthetic Compose parser rejected the fixture")
    return json.loads(run.stdout)


def rejected(plan, before, after):
    try:
        validate_effective(plan, before, after)
    except TransferError:
        return
    raise SystemExit("retained or conflicting backend publication was accepted")


def main():
    with TemporaryDirectory(prefix="hotpot-compose-fixture-") as directory:
        root = Path(directory)
        # Fixed contents only; no arguments, user paths or live files.
        (root / "fixture.env").write_text("FIXTURE_ONLY=synthetic-not-a-secret\n", encoding="utf-8")
        (root / "base.yml").write_text(SOURCE, encoding="utf-8")
        (root / "resources.yml").write_text(RESOURCE_OVERLAY, encoding="utf-8")
        (root / "ports.yml").write_text(PORT_OVERLAY, encoding="utf-8")
        (root / "append.yml").write_text(APPEND_ONLY, encoding="utf-8")
        plan = generate(SOURCE, "app", "edge", 8080, 18081)
        (root / "candidate.yml").write_text(plan.candidate, encoding="utf-8")
        before = effective(root, "base.yml", "resources.yml")
        after = effective(root, "candidate.yml", "resources.yml")
        result = validate_effective(plan, before, after)
        if result["status"] != "effective-model-validated":
            raise SystemExit("synthetic port transfer did not validate")
        # The original source is unchanged in both cases. An append-only
        # ports: [] override cannot remove the backend's inherited binding.
        rejected(plan, before, effective(root, "base.yml", "resources.yml", "append.yml"))
        rejected(plan, before, effective(root, "candidate.yml", "resources.yml", "ports.yml"))
        # Direct fixture assertions for worker and effective resource preservation.
        worker = after["services"]["worker"]
        if not worker.get("depends_on") or not worker.get("mem_limit") or not worker.get("cpus"):
            raise SystemExit("resource overlay/dependency lost")
        if worker != before["services"]["worker"]:
            raise SystemExit("worker effective config changed")
    print("Synthetic real Compose parser port-transfer checks passed")


if __name__ == "__main__":
    main()
