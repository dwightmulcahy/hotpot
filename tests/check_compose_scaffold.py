"""CI-only real Compose parser rehearsal for a generated LAN-only scaffold."""
from __future__ import annotations

from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hotpot_common.app_registry import parse_app_registry
from scripts.compose_scaffold import validate_scaffold, generate_scaffold
from test_compose_scaffold import BASE, specification
from check_compose_port_transfer import RESOURCE_OVERLAY, effective


def main():
    with TemporaryDirectory(prefix="hotpot-compose-scaffold-") as directory:
        root = Path(directory)
        # Only hard-coded synthetic files/paths; no arbitrary inputs.
        spec = specification() | {"project": "hotpot-port-fixture"}
        plan = generate_scaffold(BASE, spec)
        for name, text in {"fixture.env": "FIXTURE_ONLY=synthetic-not-a-secret\n",
                           "original.yml": BASE, "staged.yml": plan.staged_source,
                           "candidate.yml": plan.candidate,
                           "resources.yml": RESOURCE_OVERLAY}.items():
            (root / name).write_text(text, encoding="utf-8")
        models = [effective(root, filename, "resources.yml")
                  for filename in ("original.yml", "staged.yml", "candidate.yml")]
        proxy = models[1]["services"]["edge"]
        print("Synthetic parser proxy missing fields:", sorted(set(plan.definition) - set(proxy)), flush=True)
        print("Synthetic parser proxy extra fields:", sorted(set(proxy) - set(plan.definition)), flush=True)
        print("Synthetic parser structural field differences:", sorted(k for k in set(proxy) & set(plan.definition) if proxy[k] != plan.definition[k]), flush=True)
        print("Synthetic parser image defaults:", {k: proxy.get(k) for k in ("command", "entrypoint")}, flush=True)
        print("Synthetic parser bind-policy shapes:", [{k: v[k] for k in ("type", "read_only", "bind") if k in v} for v in proxy.get("volumes", [])], flush=True)
        result = validate_scaffold(plan, *models)
        if result["status"] != "effective-model-validated":
            raise SystemExit("generated scaffold validation failed")
        registry = parse_app_registry(plan.registry)
        app = registry.apps[0]
        if app.instance_id != "fixture-app" or app.service != "edge" or not app.credentials:
            raise SystemExit("generated registry entry did not parse")
        if hasattr(registry, "schema_version"):
            if registry.schema_version != 2 or app.desired is None or app.desired.workers != ("worker",):
                raise SystemExit("generated desired registry metadata did not parse")
        else:
            print("Legacy parser verified existing fields; require schema-v2 parser integration before merge")
    print("Synthetic generated LAN-only scaffold Compose parser checks passed")


if __name__ == "__main__":
    main()
