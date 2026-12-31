"""CI-only real Compose parser rehearsal for the QNAP-style host-mode candidate."""
from __future__ import annotations

from dataclasses import asdict
from importlib.util import find_spec
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hotpot_common.app_registry import parse_app_registry
from scripts.compose_qnap_scaffold import generate_qnap_scaffold, validate_qnap_scaffold, TransferError
from test_compose_qnap_scaffold import QNAP_SOURCE, qnap_spec, allocation
from check_compose_port_transfer import RESOURCE_OVERLAY, PORT_OVERLAY, effective


def allocation_fixture():
    if find_spec("hotpot.network_allocation") is None:
        print("Require integrated static allocator before merge")
        return allocation()
    from hotpot.network_allocation import plan_static_address
    plan = plan_static_address(driver="bridge", ipv6_enabled=False,
                               subnets=["172.30.0.0/24"], gateway="172.30.0.1",
                               dynamic_pool="172.30.0.0/26",
                               assignments={"app": "172.30.0.12", "worker": "172.30.0.13"},
                               other_networks=["192.0.2.0/24"], reserved_addresses=[],
                               target="app", preferred="172.30.0.250")
    return asdict(plan)


def main():
    with TemporaryDirectory(prefix="hotpot-qnap-scaffold-") as directory:
        root = Path(directory)
        spec = qnap_spec() | {"project": "hotpot-port-fixture"}
        plan = generate_qnap_scaffold(QNAP_SOURCE, spec, allocation_fixture(), "br-fixture")
        for name, text in {"fixture.env": "FIXTURE_ONLY=synthetic-not-a-secret\n",
                           "original.yml": QNAP_SOURCE, "candidate.yml": plan.candidate,
                           "resources.yml": RESOURCE_OVERLAY, "ports.yml": PORT_OVERLAY}.items():
            (root / name).write_text(text, encoding="utf-8")
        before, after = [effective(root, filename, "resources.yml")
                         for filename in ("original.yml", "candidate.yml")]
        if validate_qnap_scaffold(plan, before, after)["status"] != "effective-model-validated":
            raise SystemExit("synthetic host-mode candidate did not validate")
        try:
            validate_qnap_scaffold(plan, before, effective(root, "candidate.yml", "resources.yml", "ports.yml"))
        except TransferError:
            pass
        else:
            raise SystemExit("overlay reintroduced backend publication without rejection")
        if before["services"]["worker"] != after["services"]["worker"]:
            raise SystemExit("worker effective configuration changed")
        registry = parse_app_registry(plan.registry)
        app = registry.apps[0]
        if app.instance_id != "fixture-app" or app.service != "edge" or not app.credentials:
            raise SystemExit("generated registry entry did not parse")
        if hasattr(registry, "schema_version"):
            if registry.schema_version != 2 or app.desired is None or app.desired.backend_address != "172.30.0.250":
                raise SystemExit("generated static-address desired metadata did not parse")
        else:
            print("Require integrated schema-v2 registry parser before merge")
    print("Synthetic QNAP-style host-mode Compose parser checks passed")


if __name__ == "__main__":
    main()
