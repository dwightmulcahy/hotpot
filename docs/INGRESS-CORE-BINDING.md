# Offline core ingress binding contract

The mixed-ingress registry schema describes two desired core identities for
one application. This incremental binding helper remains **planning-only**:
the existing public `load_app_registry()`/environment registry startup
still rejects separate ingress metadata. No runtime activation or dashboard
collection/enforcement mapping is enabled here.

`hotpot_common.ingress_binding.resolve_ingress_binding(registry, own_id)`
accepts a parsed schema-2 registry and an explicit exact core ID. It refuses
missing, ambiguous, aliased or inconsistent core/listener identity and
requires the LAN core to match the primary application identity. The helper
returns only that core's explicit collector and policy file references,
validated to its own `/run/secrets/<core-id>/` scope. It does not open any
credential file, and the private references, URLs and network properties
are omitted from the binding repr. Do not serialize the binding itself.

The logical configuration contract is intentionally strict:

- Direct LAN core: exact explicit bind address and port; direct identity mode
  with no trusted proxy CIDRs. LAN source filtering must be verified in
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
  prohibited. Wildcard binds, alternate container-internal listener ports
  or aliases are not silently inferred.

`validate_logical_configuration(binding, ..., credential_environment=...)`
accepts the consumer's explicit configuration and complete credential
environment. It rejects global admin/collector/policy token values **or file
overrides** for mixed ingress, ensuring a future runtime consumer must use
the exact per-core references, not an inherited fallback. No value is logged.
Actual token content/file ownership, runtime socket, Docker routing, LAN
publication, firewall, and independent verification are not checked.

`ingress_groups(registry)` is the safe grouping projection for a future
read-only dashboard adapter: primary app ID plus core IDs and ingress role,
with legacy single-core groups preserved. No addresses, endpoints, paths,
credential values, or protection claims are included. The existing registry
`by_id()` continues to return primary applications only.

Before enabling this feature, integrate the actual core startup credential
reader with scoped-only access, verify real independent listeners, and
adapt dashboard collection, policy targeting, Cloudflare public control and
telemetry aggregation to explicit core IDs. Validate listener and dashboard
token isolation end to end. Until both consumers and those invariants are
implemented and tested, keep mixed registry runtime loading fail closed.
