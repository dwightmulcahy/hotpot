# Explicit LAN-only proxy scaffold

This constrained P1 planning increment extends the port-transfer foundation
to add a new nonroot Hotpot core in the same bridge-network Compose project,
then transfer one explicitly reviewed existing IPv4 host bookmark to it.
It does **not** enable a public route, create a service account, modify a
registry file, allocate a network, create directories, write credentials,
start containers, or apply firewall changes.

Use only synthetic or independently sanitized offline source/model fixtures.
The Python planning API accepts an exact specification mapping:

    from scripts.compose_scaffold import generate_scaffold, validate_scaffold

    plan = generate_scaffold(source_text, explicit_specification)
    # plan.staged_source: source + new private proxy (no publication yet)
    # plan.candidate: staged source with old host publication transferred
    # plan.registry: standalone desired schema-v2 registry entry
    # plan.redacted_summary: fixed structural counts and approval requirements
    report = validate_scaffold(plan, original_model, staged_model, candidate_model)

The specification fields are strict:

- profile must be "lan-only" and public_ingress must be "disabled".
  Mixed/public/tunnel-only generation is not implemented by this scaffold
  and is refused rather than silently exposing an application.
- project, backend, proxy, network: explicit existing project, backend
  service, new proxy service and resolved shared bridge network names.
- instance_id, display_name, profiles: explicit registry identity/display
  name and nonempty approved deception profile list.
- backend_protocol, backend_port, proxy_port, health_path: exact approved
  HTTP(S) backend route/port, new proxy listen port, and safe health path.
  Backend needs an existing effective healthcheck. A different proxy port
  does not change the external host port.
- workers: explicit complete same-network and backend-dependent service
  list. Unknown, missing or additional relationships require review.
- lan_cidrs: explicit same-family private IPv4 CIDRs covering the already
  published specific private non-loopback host address. The generated
  registry records this desired policy, but it does not enforce firewall
  source restrictions. Explicit host firewall approval remains mandatory.
- image: approved digest-pinned Hotpot image reference.
- uid, gid: explicit nonroot IDs.
- registry_host_file, collector_host_file, policy_host_file, data_host_dir:
  distinct explicit canonical absolute host path references, with no
  shared or nested references. Do not include values, read file contents,
  or assume path existence, ownership, symlink safety or permissions.

The generated core has direct client identity mode, no trusted proxy CIDRs,
no admin token environment, read-only root, no-new-privileges, dropped
capabilities, bounded temporary filesystem, dedicated scoped credential
file mounts, read-only registry mount and separate data mount. All mount
sources must exist and are marked create_host_path=false. The registry
entry points to the same two distinct scoped container credential paths.
The dashboard needs its own appropriately scoped read-only references;
that wiring is explicitly outside this scaffold. A standalone generated
registry artifact is not an automatic merge into a live registry.

The original, staged and candidate effective Compose models must be parsed
using the same project identity, interpolation context and complete ordered
overlays. Every original effective value must remain identical except the
transfer; the staged new service's effective configuration must match the
generated security/health/network/credential-mount policy exactly. Source
anchors, env-file references, existing app/worker settings, comments and
resource overlays are preserved. Unknown overrides and unsupported target
structures fail closed.

CI exercises the real Docker Compose parser on hard-coded synthetic source,
env fixture, resource overlay and worker dependency, with no actual daemon,
user configuration, credentials or network. The schema-v2 desired artifact
must also be verified against the integrated registry parser before merge.

This is not a deployment-approved plan. The operator must independently
validate approved image availability, target Compose compatibility,
credential and storage permissions, effective firewall rules, no conflicting
listeners or external ingress, actual healthy routes and worker continuity,
backup/rollback procedure and deployment approval. QNAP host-network,
multi-file source edits, mixed/public trusted-proxy scaffolds, independent
network allocation and transaction/UI integration remain separate work.
