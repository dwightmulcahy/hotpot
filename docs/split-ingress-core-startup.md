# Separate-ingress core startup (explicit opt-in)

The separate-ingress registry schema and pure binding validator can now
be consumed by the core's normal `hotpot.main` startup/preflight path.
Existing single-core deployments remain unchanged. Mixed activation is
**not a complete deployable profile**: the centralized dashboard loader
still rejects mixed records until its independent collection, policy and
Cloudflare routing consumers are implemented and verified.

Each core must explicitly configure:

- `HOTPOT_ENABLE_SPLIT_INGRESS=true` (or `1`; default disabled).
- `HOTPOT_APP_REGISTRY` with the explicit schema-2 separate-core records.
- `HOTPOT_INSTANCE_ID` exactly equal to its own declared core ID.
- `HOTPOT_BIND`, `HOTPOT_PORT`, `HOTPOT_CLIENT_IP_MODE`,
  `HOTPOT_TRUSTED_PROXY_CIDRS`, and `HOTPOT_UPSTREAM` exactly matching
  the pure registry binding.

The LAN core must use direct client identity, no proxy-peer trust, and
its separate declared listener; the trusted ingress uses explicit
Cloudflare identity mode and the exact loopback peer or dedicated
private-network /32 peer declared by the model. Bind/port values are actual listener settings in that core's networking
namespace. For an explicit bridge-mode LAN record, the distinct private
`bind_address`/`bind_port` are required, not the recorded host publication.
For host mode or trusted private ingress the actual bind equals the listener.
Do not substitute wildcards or infer Docker publication; separately verify
the effective Compose model. Explicit `public_only=true` permits one trusted
core matching the primary app identity, without a LAN listener or Docker
host publication. No bind or
identity mismatch is silently normalized. The upstream is the declared
shared backend address/service, explicit protocol and port, without
credentials or alternate path/query/fragment.

Global admin, collector or policy token environment values and
`_FILE` overrides are forbidden before any scoped credential file read.
The core reads only its own collector/policy references under
`/run/secrets/<own-core-id>/`, through no-follow directory descriptors.
Both files must be owned by the runtime UID, regular, single-linked,
non-executable and private (no group/other permissions), bounded,
non-empty and contain distinct printable token values. Supply each core
only its own credential directory. The mount isolation and separate
persistent data directory must be checked by the future deployment
planner/operator; matching logical names does not prove actual mounts.
Optional notification configuration remains separately application-owned.

Preflight validates the same settings object passed to the running core;
invalid split settings return fixed, redacted diagnostics. The default
mixed registry load still fails closed if no opt-in is present.
`--check-config` exercises the normal settings/preflight path.

The synthetic regression tests invoke actual core startup selection
and preflight with mocked file/socket/application operations. No real
listener, secret, Docker or NAS is accessed by these tests. Code-level
startup support does not establish physical bridge membership, tunnel
peer identity, public path protection, or deployment approval.
