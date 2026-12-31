# Constrained standard Docker split ingress drafts

This offline draft increment addresses #95 for a single reviewed Compose
project, one app backend and its explicitly listed workers. It never reads
Docker, files, credentials, DNS or the Cloudflare API, starts containers,
writes a firewall or authorizes deployment. Existing QNAP LAN-only scaffolds
are separate. Do not assume this standard bridge model works on QNAP.

Call `generate_split(source, spec)`, then verify with
`validate_split(draft, original_effective, candidate_effective)`.
Both effective models must be the actual Docker Compose parser output
using exactly the same reviewed project and overlays; never pass secrets
or run untrusted Compose input through a parser. The CI check uses fixed
synthetic YAML, the actual parser, one resource overlay, both ingress
profiles and a negative retained-backend-port overlay. The returned
summary is deliberately redacted. Source, candidate, registry and origin
record are private operator artifacts: they preserve unrelated source
settings including potential existing secret references and must not be
logged or printed.

## Explicit input

See the synthetic `specification()` and `SOURCE` in
`tests/test_compose_split_scaffold.py` for the complete input shape.
The nested app field is the existing LAN scaffold base recipe (retains its
historical lan-only/disabled fields so public permission cannot be implicit
in old callers). The outer profile must independently declare
`mode = mixed | tunnel-only`, `public_ingress = explicitly-approved`,
an exact public hostname, zone ID, tunnel UUID and
`tunnel_scope = dedicated-application-reviewed`. The tunnel-only choice
explicitly retires the old LAN bookmark rather than preserving it. This
choice is not inferred from an existing tunnel route. The tunnel must be
dedicated to this application: do not attach an isolated replica of a
shared tunnel whose other origins are not reachable from this frontend.

Provide separate instance IDs, data paths and token file references for
both scopes, pinned image digest references for Hotpot and cloudflared,
a reviewed existing explicit IPv4 backend bridge subnet, and a new
nonoverlapping private tunnel subnet with distinct static core and relay
addresses. No raw token values are accepted. Remote-managed cloudflared
must support the official [token-file option](https://developers.cloudflare.com/tunnel/reference/run-parameters/#token-file)
(2025.4.0 or newer), and the selected immutable image must already have
been independently accepted. Its token is a separate tunnel credential,
not either CF API token or Hotpot token. The token file must be readable
only by the selected non-root relay account, with private parent paths.
Hotpot instance files need separate exact ownership and private mounts;
the rootless user/storage and selected image must be validated by operator.

## Exact candidate topology

- The backend's sole explicit old IPv4 TCP publication is removed in
  source, not overridden. Unrelated service settings, worker dependencies,
  egress, resources, environment file references and anchors survive.
- Mixed mode: a LAN direct-mode core with one static IPv4 address on the
  existing non-internal backend bridge and no trusted peer. The old host
  IP/port is published to the core port, not the backend. The static core
  address must be outside the bridge's explicit dynamic allocation pool.
  The backend and its listed workers are the only preexisting attachments.
- Trusted core: exact static bind IP on a newly created dedicated tunnel
  frontend, and the approved existing backend bridge. It has **no host
  port publication**; the only trusted proxy CIDR is the dedicated relay's
  exact /32. The relay joins only that frontend, not the backend; it has
  no host port, host networking, privileges or app token mounts. Its
  pinned image and token file are explicit. The frontend is not internal
  so the relay can establish outbound tunnel connectivity.
- Both cores are non-root, scoped mount/read-only with cap drop and
  healthcheck. The registry contains one logical app/shared backend,
  separate identities and credential file references, and explicit
  actual container bind versus LAN published endpoint. The tunnel-only
  registry contains one trusted primary only. A separate origin draft
  records exact selected hostname/tunnel/zone and trusted bind URL; it
  is not a provider approval or verified route.
- The validator rejects existing attachment/worker collisions, dynamic
  range collisions, unresolved or overlapping bridge inventory, any
  retained backend port, unintended new service/port/network/config
  or changed unrelated effective resource. It checks both generated
  bindings through the actual registry/runtime logical validator.

The optional loopback-only status dashboard can group the generated
registry after the operator installs collector-only token files, a
separate viewer credential and verifies host routing to exact literal
container bind endpoints. This generator does not attach a dashboard
container to the trusted relay network or enable policy/control actions.

## Required independent acceptance

The source transformation is intentionally not a generic YAML patcher. It
cannot migrate arbitrary anchors in the target service, multiple old
published ports, multi-file target port definitions, shared tunnel
origins, unknown/alternate host networking, external/custom/IPv6 bridges,
QNAP mixed ingress, or automatic conflict-free address allocation across
a real host. It cannot prove effective Docker DNAT, backend bypass
denial, DNS, health, trust, tunnel routing or host firewall policy. Before
applying independently verify source/project/digest/path provenance,
actual host bridge subnets, allocated addresses including other projects,
stale containers and routes, real firewall/DNAT ordering, worker health,
denial of direct published/backdoor paths, ACLs and scoped credentials.
Use the separately approved provider plan and manual physical acceptance
steps; no generated draft authorizes publication or deployment.
