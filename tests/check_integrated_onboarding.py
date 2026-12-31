"""Real Compose parser + injected offline onboarding acceptance.

Run only against these fixed synthetic fixtures. No Docker daemon, host
deployments, actual credentials or network calls are used.
"""
from dataclasses import asdict
import copy
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hotpot.network_allocation import plan_static_address
from dashboard.applications import project_discovery
from dashboard.onboarding import build_review
from hotpot_common.app_registry import AppRegistry, parse_app_registry
from scripts.audit_backend_exposure import audit
from scripts.compose_port_transfer import TransferError
from scripts.generate_onboarding_artifacts import create_bundle, verify_bundle, write_bundle
from scripts import proxy_activation as activation
from scripts import deployment_transaction as tx, runtime_deployment as runtime
from scripts.detect_deployment_drift import compare
from scripts.discover_applications import discover
from scripts.review_deployment_profile import review
from check_compose_port_transfer import effective, RESOURCE_OVERLAY, PORT_OVERLAY
from test_compose_scaffold import BASE, specification
from test_compose_qnap_scaffold import QNAP_SOURCE, qnap_spec
from test_runtime_deployment import Fixture
from test_proxy_activation import Fixture as ActivationFixture
from test_discover_applications import declared, model, runtime as runtime_fact

PROJECT = "hotpot-port-fixture"
STATIC_ARGS = {"driver": "bridge", "ipv6_enabled": False,
               "subnets": ["172.30.0.0/24"], "gateway": "172.30.0.1",
               "dynamic_pool": "172.30.0.0/26",
               "assignments": {"app": "172.30.0.12", "worker": "172.30.0.13"},
               "other_networks": ["192.0.2.0/24"], "reserved_addresses": [],
               "target": "app", "new_target": False, "preferred": "172.30.0.250"}
APPLY = "d" * 64
ROLLBACK = "e" * 64


def digest_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def discovery_before(before):
    backend = before["services"]["app"]
    port = backend["ports"][0]
    identity = "fixture-app"
    value = {"schema": 1, "topology": {"schema": 1,
             "networks": [{"id": "appnet", "ipv6": False}],
             "runtime": [
                 runtime_fact(PROJECT, "app", "a", networks=["appnet"],
                              published=[{"address": port["host_ip"], "port": int(port["published"])}]),
                 runtime_fact(PROJECT, "worker", "b", networks=["appnet"])]},
             "compose": [model(PROJECT, [
                 declared("app", "backend", identity),
                 declared("worker", "worker", identity, depends_on=["app"])])]}
    report = discover(value)
    assert report["protection"] == "unverified"
    app = report["applications"][0]
    assert app["id"] == identity
    # No proxy exists yet: this is explicitly an unresolved discovery
    # candidate, not a detected protected application.
    assert app["status"] == "needs-input"
    assert "ambiguous-core" in app["reasons"]
    return {"address": port["host_ip"], "port": int(port["published"])}, report


def prepare(root, qnap):
    spec = (qnap_spec() if qnap else specification()) | {"project": PROJECT}
    source = QNAP_SOURCE if qnap else BASE
    # The preexisting fixture is parsed first, before any candidate is generated.
    for name, content in {"original.yml": source, "fixture.env": "FIXTURE_ONLY=synthetic-not-a-secret\n",
                          "resources.yml": RESOURCE_OVERLAY, "ports.yml": PORT_OVERLAY}.items():
        (root / name).write_text(content, encoding="utf-8")
    before = effective(root, "original.yml", "resources.yml")
    bookmark, discovery_report = discovery_before(before)
    # Actual wizard projection and serializer from the discovered app.
    review_artifact = build_review({"source": "discovered", "discovered_id": "fixture-app",
        "app_id": "", "project": "", "backend_service": "",
        "profile": "qnap-lan" if qnap else "standard-compose-lan",
        "lan_port": str(bookmark["port"]), "preserve_bookmarks": "yes"},
        AppRegistry((), "synthetic"), project_discovery(discovery_report))
    assert review_artifact["deployment"]["executable"] is False
    assert review_artifact["observed_protection"] == "unverified"
    assert len(review_artifact["members"]) == 2
    extras = ({"allocation": asdict(plan_static_address(**STATIC_ARGS)), "bridge_name": "br-fixture"}
              if qnap else {})
    bundle = create_bundle(review_artifact, source, spec, **extras)
    private = root / "private-draft"
    write_bundle(bundle, private)
    plan = bundle.scaffold
    # Copy the byte-identical generated artifacts into the fixture's parser
    # directory so all relative env-file and resource-overlay context is shared.
    (root / "candidate.yml").write_bytes((private / "candidate.compose.yaml").read_bytes())
    if not qnap:
        (root / "staged.yml").write_bytes((private / "staged.compose.yaml").read_bytes())
    after = effective(root, "candidate.yml", "resources.yml")
    staged = None if qnap else effective(root, "staged.yml", "resources.yml")
    receipt = verify_bundle(bundle, private, before, after, staged=staged)
    assert receipt["status"] == "effective-model-validated"
    assert receipt["apply"] is False and receipt["runtime_verified"] is False
    try:
        verify_bundle(bundle, private, before, effective(root, "candidate.yml", "resources.yml", "ports.yml"), staged=staged)
    except (TransferError, ValueError):
        pass
    else:
        raise AssertionError("reintroduced backend publication passed validation")
    candidate_path = private / "candidate.compose.yaml"
    candidate_path.write_bytes(b"tampered")
    try:
        verify_bundle(bundle, private, before, after, staged=staged)
    except ValueError:
        pass
    else:
        raise AssertionError("changed private candidate was accepted")
    candidate_path.write_bytes(bundle.files["candidate.compose.yaml"])
    assert verify_bundle(bundle, private, before, after, staged=staged)["status"] == "effective-model-validated"
    assert before["services"]["worker"] == after["services"]["worker"]
    assert not after["services"]["app"].get("ports")
    return source, plan, before, staged, after, bookmark


def declared_review(plan, bookmark, qnap):
    registry = parse_app_registry(plan.registry)
    desired = registry.apps[0].desired
    assert desired.workers == ("worker",)
    assert desired.listeners[0].address == bookmark["address"]
    assert desired.listeners[0].port == bookmark["port"]
    policy = {"backend_published": False, "backend_host_network": False,
              "proxy_listeners": [bookmark], "backend_networks": ["appnet"],
              "ipv6_enabled": False,
              "ingress_routes": [{"id": "lan", "kind": "lan", "destination": "hotpot"}],
              "trusted_proxy_cidrs": [], "firewall_order": True,
              "credential_refs": [{"id": "reader", "scope": "collector"},
                                  {"id": "writer", "scope": "policy"}]}
    document = {"schema": 1, "app": "fixture-app", "profile": "qnap-host" if qnap else "standard-compose",
                "architecture": "qnap-host" if qnap else "standard-compose", "ingress": "lan-only",
                "public_opt_in": False, "bookmarks": [bookmark], "policy": policy,
                "frontends": [{"listener": bookmark, "core": "edge", "mode": "direct", "trusted_cidrs": []}],
                "workers": [{"service": "worker", "networks": ["appnet"]}],
                "allocation": copy.deepcopy(STATIC_ARGS) if qnap else None}
    assert review(registry, document)["status"] == "review-ready"
    return registry, policy


class MemoryRuntime(Fixture):
    """The existing runtime mock backed by the real in-memory file API."""

    def __init__(self, services, originals, proposals):
        super().__init__(services)
        self.workspace = tx.MemoryWorkspace({"compose.yaml": originals["compose.yaml"],
                                             "unrelated/config.json": b"untouched"})
        self.proposals = proposals

    def apply(self, file_plan, digest):
        assert digest == APPLY
        assert tx.execute(self.workspace, file_plan, self.proposals, apply=True,
                          approved_digest=file_plan["plan_digest"])["status"] == "applied-in-memory"
        return super().apply(file_plan, digest)

    def rollback(self, file_plan, digest):
        assert digest == ROLLBACK
        assert tx.rollback(self.workspace, file_plan,
                           approved_digest=file_plan["plan_digest"])["status"] == "restored-in-memory"
        return super().rollback(file_plan, digest)


def audit_candidate(registry, policy, after, qnap):
    backend, proxy = after["services"]["app"], after["services"]["edge"]
    if qnap:
        listeners = [{"address": proxy["environment"]["HOTPOT_BIND"],
                      "port": int(proxy["environment"]["HOTPOT_PORT"])}]
    else:
        listeners = [{"address": p["host_ip"], "port": int(p["published"])} for p in proxy["ports"]]
    observed = {"backend_published": bool(backend.get("ports")),
                "backend_host_network": backend.get("network_mode") == "host",
                "backend_networks": list(backend["networks"]),
                "proxy_listeners": listeners,
                "ipv6_enabled": bool(after["networks"]["appnet"].get("enable_ipv6", False))}
    report = audit({"schema": 1, "snapshot": "fixture-model", "intended": policy,
                    "observed": observed, "required_probes": ["backend_healthy", "proxy_healthy",
                        "backend_ipv4_denied", "backend_ipv6_denied", "lan_proxy_reachable",
                        "worker_connectivity"], "probes": {}})
    assert report["status"] == "unverified"
    assert report["checks"]["backend-port-published"] == "inspected"
    assert report["checks"]["firewall-order-unverified-or-unsafe"] == "intended"
    evidence = {"schema": 1, "captured_at": 100, "applications": [
        {"id": "fixture-app", "intended": policy, "observed": observed}]}
    drift = compare(registry, evidence, now=100)
    assert drift["applications"][0]["status"] == "unknown"
    assert drift["protection"] == "unverified"


def exercise(source, generated, before, after, registry, policy, qnap):
    originals = {"compose.yaml": source.encode(), "registry.toml": None}
    proposals = {"compose.yaml": generated.candidate.encode(), "registry.toml": generated.registry.encode()}
    file_plan = tx.make_plan(PROJECT, originals, proposals)
    image = "sha256:" + "a" * 64  # purely synthetic same-image identity
    changes = [{"service": "app",
                "before": {"image": image, "config_sha256": digest_json(before["services"]["app"])},
                "after": {"image": image, "config_sha256": digest_json(after["services"]["app"])}}]
    # Runtime contract supports existing services only. The generated new
    # proxy is intentionally NOT recreated. Worker config is unchanged.
    runtime_plan = runtime.make_runtime_plan(file_plan, changes, file_apply_digest=APPLY,
                                            file_rollback_digest=ROLLBACK, storage_compatible=True)
    adapter = MemoryRuntime(changes, originals, proposals)
    assert tx.execute(adapter.workspace, file_plan, proposals)["status"] == "rehearsed"
    assert runtime.rehearsal(adapter, runtime_plan, file_plan)["status"] == "runtime-rehearsed"
    try:
        runtime.execute(adapter, adapter, runtime_plan, file_plan,
                        approved_digest="0" * 64, exclusive_maintenance=True)
    except tx.TransactionError:
        pass
    else:
        raise AssertionError("unapproved runtime plan executed")
    assert adapter.workspace.read("compose.yaml") == originals["compose.yaml"]
    assert runtime.execute(adapter, adapter, runtime_plan, file_plan,
                           approved_digest=runtime_plan["runtime_digest"],
                           exclusive_maintenance=True)["status"] == "runtime-verified-by-adapter"
    assert adapter.workspace.read("compose.yaml") == proposals["compose.yaml"]
    assert adapter.workspace.read("registry.toml") == proposals["registry.toml"]
    assert [event[2] for event in adapter.events if event[0] == "recreate"] == ["app"]
    audit_candidate(registry, policy, after, qnap)
    # Explicit simulated rollback of the successful file stage; restore the
    # synthetic existing-service state only. No runtime rollback CLI exists.
    assert adapter.rollback(file_plan, ROLLBACK)
    assert adapter.recreate(PROJECT, "app", image)
    assert adapter.workspace.read("compose.yaml") == originals["compose.yaml"]
    assert adapter.workspace.read("registry.toml") is None
    assert adapter.workspace.read("unrelated/config.json") == b"untouched"
    # Separate fresh fixture: health failure forces scoped runtime/file recovery.
    failing = MemoryRuntime(changes, originals, proposals)
    failing.fail_health = "app"
    try:
        runtime.execute(failing, failing, runtime_plan, file_plan,
                        approved_digest=runtime_plan["runtime_digest"], exclusive_maintenance=True)
    except tx.TransactionError as error:
        assert "original runtime restored" in str(error)
    else:
        raise AssertionError("health failure was accepted")
    assert failing.workspace.read("compose.yaml") == originals["compose.yaml"]
    assert failing.workspace.read("registry.toml") is None
    assert failing.workspace.read("unrelated/config.json") == b"untouched"
    assert [event[2] for event in failing.events if event[0] == "recreate"] == ["app", "app"]
    assert failing.state["app"]["config_sha256"] == changes[0]["before"]["config_sha256"]


class ActivationMemory(ActivationFixture):
    """Synthetic activation receipts and the actual memory file transaction."""

    def __init__(self, bundle, originals, proposals):
        super().__init__(bundle)
        self.workspace = tx.MemoryWorkspace({"compose.yaml": originals["compose.yaml"],
                                             "unrelated/config.json": b"untouched"})
        self.proposals = proposals
        self.file_plan = tx.make_plan(PROJECT, originals, proposals)

    def stage_candidate(self, plan, candidate, digest):
        assert digest == APPLY
        assert candidate.encode() == self.proposals["compose.yaml"]
        assert tx.execute(self.workspace, self.file_plan, self.proposals, apply=True,
                          approved_digest=self.file_plan["plan_digest"])["status"] == "applied-in-memory"
        return super().stage_candidate(plan, candidate, digest)

    def recreate_backend(self, project, service, image):
        self.events.append(("backend", project, service, image))
        original = self.plan["before"][service]
        self.current[service] = {**original,
                "id": ("c" if self.staged else "f") * 64,
                "config": self.plan["backend_config"] if self.staged else original["config"],
                "bindings": [] if self.staged else original["bindings"]}
        return True

    def launch_exact_proxy(self, project, proxy, image):
        self.events.append(("launch", project, proxy, image))
        self.current[proxy] = {"id": "d" * 64, "image": image, "config": self.plan["proxy_config"],
                               "healthy": True, "bindings": self.plan["proxy_binding"]}
        return "d" * 64

    def rollback(self, plan, digest):
        assert digest == ROLLBACK
        assert tx.rollback(self.workspace, self.file_plan,
                           approved_digest=self.file_plan["plan_digest"])["status"] == "restored-in-memory"
        return super().rollback(plan, digest)


def exercise_activation(source, generated, before, staged, after):
    """Only the standard bridge scaffold has the #145 mock activation contract."""
    originals = {"compose.yaml": source.encode(), "registry.toml": None}
    proposals = {"compose.yaml": generated.candidate.encode(), "registry.toml": generated.registry.encode()}
    hashes = {name: digest_json(config) for name, config in before["services"].items()}
    candidate = {name: digest_json(config) for name, config in after["services"].items()}
    bindings = before["services"]["app"]["ports"][0]
    records = {"app": {"id": "a" * 64, "image": "sha256:" + "1" * 64, "config": hashes["app"],
                       "healthy": True, "bindings": [[bindings["host_ip"], int(bindings["published"]), bindings["target"]]]},
               "worker": {"id": "b" * 64, "image": "sha256:" + "3" * 64, "config": hashes["worker"],
                          "healthy": True, "bindings": []}}
    bundle = {"source": source, "spec": generated.spec, "models": [before, staged, after],
              "before": records, "original_hashes": hashes, "candidate_hashes": candidate,
              "proxy_image": "sha256:" + "7" * 64, "firewall_receipt": "8" * 64,
              "mount_receipt": "9" * 64, "file_apply_digest": APPLY, "file_rollback_digest": ROLLBACK}
    plan, regenerated = activation.make_plan(bundle)
    assert regenerated.candidate == generated.candidate
    adapter = ActivationMemory(bundle, originals, proposals)
    try:
        activation.execute(bundle, adapter, adapter, adapter, approved_digest="0" * 64,
                           exclusive_maintenance=True)
    except activation.ActivationError:
        pass
    else:
        raise AssertionError("unapproved activation was accepted")
    assert adapter.workspace.read("compose.yaml") == originals["compose.yaml"]
    result = activation.execute(bundle, adapter, adapter, adapter, approved_digest=plan["activation_digest"],
                                exclusive_maintenance=True)
    assert result["status"] == "verified-by-injected-adapter"
    assert adapter.workspace.read("compose.yaml") == proposals["compose.yaml"]
    assert adapter.current["worker"] == records["worker"]
    assert adapter.events.index(("denied",)) < next(i for i, event in enumerate(adapter.events) if event[0] == "launch")
    assert activation.verify(bundle, adapter.current, "d" * 64)["physical_isolation_verified"] is False
    assert activation.review_journal(adapter.receipts, plan["activation_digest"])["status"] == "completed-receipt"
    # Failure AFTER the new core is known exercises exact container receipt
    # removal and both file and backend restoration (all injected/memory).
    failing = ActivationMemory(bundle, originals, proposals)
    failing.bad = "edge"
    try:
        activation.execute(bundle, failing, failing, failing, approved_digest=plan["activation_digest"],
                           exclusive_maintenance=True)
    except activation.ActivationError as error:
        assert "original service state restored" in str(error)
    else:
        raise AssertionError("failed proxy health was accepted")
    assert failing.workspace.read("compose.yaml") == originals["compose.yaml"]
    assert failing.workspace.read("registry.toml") is None
    assert failing.workspace.read("unrelated/config.json") == b"untouched"
    assert "edge" not in failing.current
    assert failing.current["worker"] == records["worker"]
    assert failing.current["app"]["config"] == records["app"]["config"]
    assert ("remove", PROJECT, "edge", "d" * 64) in failing.events
    assert activation.review_journal(failing.receipts, plan["activation_digest"])["status"] == "rollback-receipt"


def main():
    for qnap in (False, True):
        with TemporaryDirectory(prefix="hotpot-integrated-synthetic-") as directory:
            source, plan, before, staged, after, bookmark = prepare(Path(directory), qnap)
            registry, policy = declared_review(plan, bookmark, qnap)
            exercise(source, plan, before, after, registry, policy, qnap)
            if not qnap:
                exercise_activation(source, plan, before, staged, after)
    print("Synthetic wizard/artifact/parser, in-memory file and injected activation/rollback acceptance passed.")
    print("No production runtime adapter or live activation; actual isolation and physical QNAP acceptance remain unverified.")


if __name__ == "__main__":
    main()
