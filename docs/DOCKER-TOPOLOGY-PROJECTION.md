# Authorized local Docker topology projection

The [offline topology evidence collector](BACKEND-EXPOSURE-COLLECTOR.md) can
consume the runtime and network sections emitted by this host-only helper.
Run it only on a Docker host you administer and explicitly authorize:

    umask 077
    python3 scripts/collect_docker_topology.py --authorize-local-docker-read > private-runtime.json

Without the authorization flag it returns status 2 without calling Docker.
This helper performs narrowly fixed read-only Docker CLI commands on the
local Unix socket at /var/run/docker.sock. It does not start or alter
containers, networks, firewall rules, Compose configuration, or application
data; it does not invoke a shell, contact a remote daemon, or perform active
probes. Docker access itself remains a powerful privilege: do not mount the
socket into the public proxy or dashboard. Rootless/custom sockets, unsupported
Docker installations and non-POSIX systems are deliberately not auto-detected.

Only a fixed snapshot of container IDs, Compose project/service labels, running
state, effective mode, configured/actual published port bindings, attached
network names and network IPv6 state is collected. The Docker CLI formats the
response before returning it to the helper. No raw inspect output, environment
variables, arbitrary labels, commands, image metadata, volume contents,
credential references, or secret values are requested or emitted. Command
arguments are fixed except validated immutable Docker IDs; inherited Docker
context overrides are not passed to the subprocess. Each command and capture
has bounded time and output, and inventory list changes or ambiguous replicas
fail closed. A stopped container's configured exposure is retained; running
dynamic bindings require corresponding actual published port evidence.

The success JSON contains schema 1, runtime and networks fields, as documented
for the offline collector. Use these sections *privately*; they contain
operational identifiers and binding addresses. The reserved synthetic project
hotpot-unmanaged-inventory identifies containers lacking both Compose labels,
so an unrelated container sharing an application's backend network cannot
silently disappear from the snapshot. Unknown driver/mode remains unknown.
For comparison, project the Compose effective configuration independently,
including actual resolved network names and overlays; the helper does not
read Compose YAML or invoke docker compose config, which could expose
interpolated credentials. Independently inspect host listener, ingress, trust,
firewall and credential-scope evidence. The runtime inventory is not a
transactional snapshot, proof of all routes, or a substitute for authorization
and approved per-endpoint tests. Recollect after any observed state change.

Exit 0 means projected inventory only, 1 means unavailable/invalid/incomplete,
2 means local authorization required. Errors are redacted fixed status codes.
Do not treat exit 0 as verified security or production readiness. Before
using this on a particular QNAP model, confirm the actual local Docker CLI
path/socket and validate its output shape; tests use mock executor responses,
not live Docker or NAS. The supported trusted local Docker executable must
be in a standard system path (/usr/local/bin, /bin or /usr/bin).
