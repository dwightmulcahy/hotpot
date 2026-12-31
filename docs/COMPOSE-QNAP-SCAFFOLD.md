# QNAP-style LAN-only host-network scaffold

This constrained offline planner uses an already approved static backend
allocation from the [static-address allocator](STATIC-ADDRESS-ALLOCATION.md).
It preserves the existing host IPv4/port bookmark by removing the backend's
direct Docker publication, adding an explicit static IPv4 attachment to its
existing named bridge, and generating a new same-project host-network
Hotpot core bound to that exact host address and port. No public ingress
or Cloudflare routes are enabled. No live QNAP, environment values, host
firewall, registry, files, credentials, Docker daemon or network is accessed.

    from dataclasses import asdict
    from scripts.compose_qnap_scaffold import generate_qnap_scaffold, validate_qnap_scaffold

    # allocation_plan is produced by the separate allocator against complete,
    # current, operator-reviewed network and address inventories.
    plan = generate_qnap_scaffold(source, explicit_spec, asdict(allocation_plan), bridge_name)
    report = validate_qnap_scaffold(plan, before_model, candidate_model)

The specification is the same strict LAN-only mapping as the
[bridge scaffold](COMPOSE-SCAFFOLD.md), except the proxy_port must be
identical to the original **published host port**, since the proxy uses
host networking. Explicit public_ingress="disabled" is required. The
source must use one direct quoted specific IPv4 TCP port binding to the
backend service and one direct inline network list naming the explicitly
approved existing bridge. No preexisting proxy, host-network backend,
advanced target attachment, inherited/flow ports, implicit publication,
public/wildcard binding, dynamic port, or multi-file source reinterpretation
is attempted. All unrelated source text and effective settings are preserved;
the replaced backend attachment retains its inline comment, and comments
belonging to removed port syntax are removed with that block.

Use an actual serialized StaticAddressPlan result from the existing
allocator, not manually guessed values. The generator checks its exact
field contract, target identity, existing address, static address outside
the dynamic pool and gateway, valid subnet/pool, noncollision with all
unchanged assignments, presence of declared worker assignments, and
nonoverlap with explicitly approved LAN CIDRs. This is a consistency
check, not a second allocator or discovery of every competing network:
recompute the allocation against complete current inventory before approval.

The original effective network must be an IPv4-only, nonexternal bridge
with the exact operator-approved bridge interface option and a single
matching IPAM subnet/gateway/dynamic range. The network definition and
all worker settings are unchanged. The candidate backend attachment must
have the exact planned static address, and no effective published ports.
The new host-network core must have no bridge attachment or Docker
publication. It binds to the original specific host IP and published
port, uses direct identity mode and no trusted proxy CIDRs, and forwards
to the approved static backend address. It uses the same nonroot,
digest-pinned, scoped-mount, no-capability and health-gate policy as the
bridge scaffold. Every unrelated effective value must compare equal.
An unexpected overlay that reintroduces backend publication fails.

The standalone generated schema-v2 registry entry records the static
backend address, desired LAN listener/CIDRs, worker references and
scoped credentials. It does not update an existing registry or mount
actual values. The private candidate YAML and registry artifact plus
redacted structural summary are planning outputs only.

CI runs real Docker Compose config parsing on fixed synthetic QNAP-style
source, named bridge IPAM, worker, env-file fixture and resource overlay;
it exercises the integrated static allocator and schema-v2 registry parser
once those predecessors are merged and rejects a reintroduced publication.

Physical acceptance remains mandatory: validate actual QNAP firmware and
Container Station Compose parsing/bridge naming, current subnet and
dynamic pool, all static/dynamic and reserved assignments, existing
listener conflict, secure bind sources and credentials, actual service
health, routes and worker continuity, and effective firewall rules
restricting LAN sources and blocking direct forwarded backend traffic.
Verify rule/bridge persistence after approved maintenance/restart and
retain rollback evidence. This planner never mutates or applies firewall
rules. A healthy host-network proxy or valid synthetic model is not proof
of isolation. Separate-project migration, mixed/public ingress,
automatic network discovery, multi-file source edits and transactions
remain outside this increment.
