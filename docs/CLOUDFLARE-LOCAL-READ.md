# Explicit local Cloudflare read transport

The [route proposal foundation](CLOUDFLARE-ROUTE-PROPOSALS.md) has an optional
host-side HTTPS read adapter. It is not mounted into any dashboard/core
and never writes provider state.

Create a private exact planning specification as described in the proposal
documentation. Preview approval digest without access:

    python3 scripts/cloudflare_local_read.py < private-spec.json

It returns authorization-required and a digest of the complete intended
read scope; no token file or network is touched. After independently
reviewing the exact scope and approving a read of your own Cloudflare
account/zone/tunnel, explicitly provide that digest and local token path:

    python3 scripts/cloudflare_local_read.py \
      --read-token-file /approved/private/read-token \
      --approve-read-sha256 REVIEWED_DIGEST < private-spec.json

The read token must be an individually scoped bearer token with only the
necessary account/tunnel and zone/DNS read permissions. The helper opens
a bounded canonical absolute path by directory descriptor without following
symlinks, requires an owned regular single-link file with 0400 or 0600 mode,
and checks the file did not change during read. It does not create token
files, alter permissions, inspect environment variables, read other files or
echo the path or value. Operator still verifies effective host ACLs and
approved ancestor directories. Use Linux/POSIX host-side execution; no
unsupported platform or QNAP credential configuration is guessed.

Only the exact approved zone-name search, account tunnel listing, selected
tunnel configuration and exact DNS hostname listing can be requested, bounded
pagination included. Transport uses HTTPS to api.cloudflare.com:443 with
the system certificate trust store; no redirects, HTTP fallback, proxy
environment, token endpoints or arbitrary methods/hosts. A separate
short-lived spawned request process enforces a ten-second parent deadline
(including system resolver, TLS, headers and reads); individual socket
operations have five-second timeouts. Response capped at 256 KiB. Worker
is closed/terminated on failure. No long-lived agent/background schedule
is installed.

The resulting JSON is the redacted proposal, not a verified route or write
authorization. Errors return fixed status without provider bodies or tokens.
Exit 2 means explicit read approval required, 1 read unavailable/invalid,
0 a proposal result was produced (which can be conflict or no-change).
Passing read approval does not authorize DNS or route changes. Tests use
only mock HTTPS/worker transport and synthetic private token files; no
real provider account was accessed.
