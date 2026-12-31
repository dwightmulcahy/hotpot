# Offline core ingress binding contract

The registry describes either two mixed-ingress core identities, or an
explicit public-only trusted core, for one application. The binding helper
is pure: default `load_app_registry()`/environment runtime loading still
rejects separate ingress metadata. Only separately enabled core startup
and loopback status-only consumers may use validated bindings.

`hotpot_common.ingress_binding.resolve_ingress_binding(registry, own_id)`
accepts a parsed schema-2 registry and an explicit exact core ID. It refuses
missing, ambiguous, aliased or inconsistent core/listener identity and
requires the LAN core (or sole explicit public-only trusted core) to match
the primary application identity. The helper
returns only that core's explicit collector and policy file references,
validated to its own `/run/secrets/<core-id>/` scope. It does not open any
credential file, and the private references, URLs and network properties
are omitted from the binding repr. Do not serialize the binding itself.

The logical configuration contract is intentionally strict:

- Direct LAN core: exact explicit bind address and port; direct identity mode
  with no trusted proxy CIDRs. Host-mode bind equals listener; bridge-mode
  bind is a distinct private endpoint on the declared backend network with
  its separately retained exact host publication address and port. LAN source filtering must be verified in
  actual host/network policy, not inferred from this logical check.
- Dedicated private-network tunnel core: explicit bind address and port,
  Cloudflare mode, exactly the distinct RFC1918 /32 peer in its listener
  record, with tunnel network separate from the backend network.
- Host-local tunnel core: only canonical `127.0.0.1` or `::1` exact listener
  and corresponding /32 or /128 peer. This trust remains shared with
  other host-local processes; physical isolation and source verification
  are separate acceptance requirements.
- The upstream scheme, literal configured backend address (or exact backend
  service name when no address is declared), port, and root path must match
  the desired metadata; usernames, passwords, query and fragment are
  prohibited. Wildcard binds or aliases are not inferred. Explicit bridge-mode bind and
  host publication may differ only with the validated distinct endpoint fields.

`validate_logical_configuration(binding, ..., credential_environment=...)`
accepts the consumer's explicit configuration and complete credential
environment. It rejects global admin/collector/policy token values **or file
overrides** for mixed ingress, ensuring a runtime consumer must use
the exact per-core references, not an inherited fallback. No value is logged.
Actual token content/file ownership, runtime socket, Docker routing, LAN
publication, firewall, and independent verification are not checked.

`ingress_groups(registry)` is the safe grouping projection for the separate
read-only dashboard adapter: primary app ID plus core IDs and ingress role,
with legacy single-core groups preserved. No addresses, endpoints, paths,
credential values, or protection claims are included. The existing registry
`by_id()` continues to return primary applications only.

Before deploying, verify real independent listeners and network mappings,
scoped token isolation and public route acceptance. Operational dashboard
policy targeting, Cloudflare public control and full telemetry remain
separate work. Default mixed registry runtime loading remains fail closed;
no logical binding authorizes deployment.
