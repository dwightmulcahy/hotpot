"""Synthetic-only real Compose effective parser test; no images/services started."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_compose_port_transfer import effective
from scripts.compose_split_scaffold import generate_split, validate_split, TransferError
from test_compose_split_scaffold import SOURCE, specification

OVERLAY = """services:
  backend:
    mem_limit: 256m
  worker:
    cpus: 0.5
    mem_limit: 128m
"""
RETAIN = """services:
  backend:
    ports:
      - "192.168.27.2:8120:3000"
"""


def main():
    with TemporaryDirectory(prefix="hotpot-split-scaffold-") as directory:
        root = Path(directory)
        for filename, content in {"original.yml": SOURCE, "resources.yml": OVERLAY,
                                  "retain.yml": RETAIN}.items():
            (root / filename).write_text(content, encoding="utf-8")
        before = effective(root, "original.yml", "resources.yml")
        for mode in ("mixed", "tunnel-only"):
            spec = specification(mode)
            spec["app"]["project"] = "hotpot-port-fixture"
            plan = generate_split(SOURCE, spec)
            (root / "candidate.yml").write_text(plan.candidate, encoding="utf-8")
            after = effective(root, "candidate.yml", "resources.yml")
            for service in plan.definitions:
                row = after["services"][service]
                expected = plan.definitions[service]
                # Structural diagnostics limited to synthetic key names.
                print(service, "effective-extra", sorted(set(row) - set(expected)),
                      "effective-different", sorted(k for k in row.keys() & expected.keys()
                                                    if row[k] != expected[k]), flush=True)
            result = validate_split(plan, before, after)
            if not result["backend_publication_removed"]:
                raise SystemExit("synthetic split scaffold missing port removal")
            try:
                validate_split(plan, before, effective(root, "candidate.yml", "resources.yml", "retain.yml"))
            except TransferError:
                pass
            else:
                raise SystemExit("retained backend publication accepted")
    print("Synthetic split ingress real Compose parser and registry binding checks passed")


if __name__ == "__main__":
    main()
