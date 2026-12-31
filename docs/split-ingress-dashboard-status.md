# Explicit split-ingress dashboard status-only adapter

This optional **loopback-only read-only status process** is an independent
consumer of separate-ingress registry metadata. It does not activate the
legacy dashboard's operational registry loader, policy reconciliation,
Cloudflare enforcement, manual actions, events database, backup jobs or
background collectors. Those consumers still fail closed for mixed
registries until independently designed and verified.

Configure the normal `python -m dashboard.main` entrypoint with:

- `HOTPOT_DASHBOARD_SPLIT_STATUS_ONLY=true` (or `1`; default off).
- `HOTPOT_APP_REGISTRY` referencing a version-2 registry whose every app
  has explicit mixed or public-only ingress records. A public-only record
  must explicitly opt in and contain exactly one trusted core.
- A separate `HOTPOT_DASHBOARD_TOKEN` or its existing file-backed form for
  viewer authentication.
- `HOTPOT_DASHBOARD_BIND=127.0.0.1` (default) or `::1`; an explicit valid
  dashboard port if not using the existing default 19090.

The status adapter refuses global/legacy admin, collector or policy
credential overrides, legacy instance JSON, Cloudflare token/route
overrides, and enabled enforcement or notifications. Each selected core
must have its distinct own collector token file, read using the same
bounded no-follow scoped reader as the core opt-in. Policy token files
are **not read**. Duplicate collector values or reuse as the viewer
credential are rejected. The operator must provide the dashboard only
the intended read-only token files; actual mount isolation remains
host acceptance.

For this conservative increment every core's declared dashboard URL
must use the exact literal address and port of its bound listener
(e.g. `http://192.0.2.10:8120`, or
`http://[::1]:18120` for a loopback IPv6 listener). No DNS alias or
separate published-port mapping is assumed. This is deliberately
narrower than the planning schema; the effective Compose generator
must model additional direct mappings before they can be accepted.
Plain HTTP carries a credential, so authorize it only inside a
verified trusted local path; HTTPS uses normal certificate verification.

Verify configuration with `python -m dashboard.main --check-config`.
It reports success/failure without contacting cores. The status-only
app installs precisely these two GET routes:

- `/health`: process liveness only, no unauthenticated topology data.
- `/api/v1/split-status`: Basic-authenticated grouped core telemetry
  (password is the dashboard viewer token).

Each requested observation sends a fixed GET to the owning core's
exact `/_hotpot/status` endpoint with only that core's collector
credential. Redirects, proxy environment, cookies, compressed responses,
oversized bodies, ambiguous JSON and unexpected core identity/config
reports are not followed or trusted. Only fixed bounded scalar metrics
and stable logical/core IDs are returned. Raw upstream, credential,
policy, event and network metadata is never included. A busy collection
fails with a bounded response rather than starting another fanout.

The result labels actions disabled and protection unverified; it cannot
apply a policy, alter Cloudflare, write deployment state or prove real
network isolation. Existing operational dashboard startup/API behavior
remains unchanged when the status-only flag is absent. Complete
operational split-ingress support and mixed Compose deployment still
require further reviewed work.
