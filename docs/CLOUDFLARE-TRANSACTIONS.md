# Scoped Cloudflare route/CNAME transaction and rollback

This host-side P2 increment adds a deliberately constrained operator workflow
on top of the [proposal](CLOUDFLARE-ROUTE-PROPOSALS.md) and
[explicit local read](CLOUDFLARE-LOCAL-READ.md) adapters. Tests use a synthetic
in-memory provider; no real Cloudflare API, credentials, DNS operation,
deployment or route is touched by CI.

## Provider contract and limitations

Official API references:
- [GET remote tunnel configuration](https://developers.cloudflare.com/api/tunnels/config/methods/get/)
- [PUT remote tunnel configuration](https://developers.cloudflare.com/api/tunnels/config/methods/update/)
- [POST DNS record](https://developers.cloudflare.com/api/dns/records/methods/create/)
- [DELETE exact DNS record](https://developers.cloudflare.com/api/dns/records/methods/delete/)

The tunnel PUT replaces the full configuration. It does not document an
atomic conditional If-Match/version guard. This is therefore not an atomic
provider transaction: an **exclusive operator change window** coordinating
all humans/agents touching that tunnel and DNS name is mandatory. A local
advisory lock additionally serializes CLI processes using the same lock
file. Fresh read + version/content comparison before and after each write
reduces stale-state risk but cannot eliminate a concurrent external writer
between API calls. Never run this against shared unmanaged provider changes.

Only these narrow changes are supported:
- Insert one exact hostname route immediately before the terminal 404
  catch-all, or retarget one unambiguous exact existing simple route.
- Create one missing proxied CNAME to the selected tunnel using automatic TTL.
- In rollback, remove only that exact newly created CNAME and restore only
  the exact inserted/changed route.

All unrelated ingress entries retain their order and content. Because a full
configuration PUT is required, this increment accepts only simple complete
HTTP(S) origins, exact or wildcard hostname entries, no path rules and no
nonempty custom origin/global policy, with a terminal 404 catch-all. Unknown
or custom settings anywhere in the replaced config are refused rather than
dropped or exposed. Configuration with alternate/deprecated global fields is
manual-review-only. Existing wrong/conflicting CNAME, A/AAAA or other DNS
records are not overwritten or deleted. WAF, Access, other hostnames,
tunnels, DNS settings and unrelated policies are never mutated.

The provider's versioned remote configuration and full exact relevant record
are inspected in memory; private plan/receipt artifacts contain hashes and
minimal exact target/old-origin metadata, not full unrelated configuration,
raw errors, tokens or secret values. A response normalization or unexpected
version increment that cannot be verified exactly requires manual recovery,
not a broad normalization guess.

## Operator workflow

1. Confirm the intended separate trusted-proxy origin, different from the
   backend endpoint, exact ownership and public hostname/zone/tunnel. Obtain
   independent current topology evidence as required by the proposal schema.
   A LAN-only profile or a healthy backend is not authorization to publish.
2. Coordinate an exclusive provider maintenance/change window. Prepare the
   private specification from the proposal docs. Obtain the exact read-scope
   digest with the local read preview. Provision two distinct least-privilege
   private token files: intended account/tunnel and zone read access; intended
   tunnel configuration and DNS edit access. Never use a global/connector
   token or share either with the public proxy/dashboard. Verify private file
   and ancestor/ACL permissions. Create one common private empty 0600 lock
   file for this exact tunnel/name on the operator host; every CLI writer must
   use it. No token or lock path is automatically created.
3. Prepare an input JSON with target (the explicit proposal specification),
   window_ref (opaque nonsecret exclusive coordination reference), issued_at,
   expires_at (UTC Unix seconds within a current interval <= ten minutes).

       umask 077
       python3 scripts/cloudflare_transaction.py prepare \
         --read-token-file /approved/private/read-token \
         --approve-read-sha256 REVIEWED_READ_DIGEST \
         < private-prepare-input.json > private-plan.json

   It reads scope, checks healthy remotely managed tunnel, exact active zone,
   route/DNS conflicts and the full supported versioned state. Review the
   returned private plan including exact target, action, before/after hashes,
   version and approval_digest. Do not automatically copy the digest into an
   apply command. No write token or network mutation is used for preparation.
4. Explicitly approve the exact plan while the exclusive window is still
   active:

       python3 scripts/cloudflare_transaction.py apply \
         --read-token-file /approved/private/read-token \
         --write-token-file /approved/private/write-token \
         --lock-file /approved/private/tunnel-name.lock \
         --approve-read-sha256 REVIEWED_READ_DIGEST \
         --approve-change-sha256 REVIEWED_PLAN_DIGEST \
         < private-plan.json > private-receipt.json

   The tool checks the approval before opening any token file; holds the
   private local lock; refuses identical read/write tokens; re-prepares and
   compares the entire plan; re-reads exact before-state immediately before
   each mutation; and verifies exact config/version and DNS state afterwards.
   Route updates happen before missing DNS creation. There is no retry of an
   uncertain write. An applied receipt records only the provider state that
   was verified, including newly created DNS record ID if applicable.
5. If rollback is needed, independently approve a *new* exclusive window.
   Prepare private JSON containing plan (original private-plan.json object),
   receipt (original applied private-receipt.json object), window_ref,
   issued_at, expires_at. Prepare rollback offline:

       python3 scripts/cloudflare_transaction.py prepare-rollback \
         < private-rollback-input.json > private-rollback-plan.json

   Review rollback plan digest and exact applied receipt. Build private JSON
   containing plan, receipt, rollback (new private-rollback-plan.json object).
   Use the same token/lock and separate explicit rollback approval:

       python3 scripts/cloudflare_transaction.py rollback \
         --read-token-file /approved/private/read-token \
         --write-token-file /approved/private/write-token \
         --lock-file /approved/private/tunnel-name.lock \
         --approve-read-sha256 REVIEWED_READ_DIGEST \
         --approve-change-sha256 REVIEWED_ROLLBACK_DIGEST \
         < private-rollback-execution.json > private-rollback-receipt.json

   Rollback refuses stale/unverified/partial receipts or any changed current
   provider version/config or DNS fingerprint. It deletes only a record
   created by this exact apply (matching full current fingerprint and ID);
   restores the inverse route change only if the resulting full config hash
   equals the original; and verifies final provider read-back. A DNS record
   that existed before apply is never deleted.

## Outcome and manual recovery

Exit 0 means preparation or an exact provider read-back result was produced
(no-change/applied/rolled-back as appropriate). Exit 1 means invalid approval
or unverified state before a supported transaction could proceed. Exit 2
returns manual-recovery-required and stage marker because a mutation might
have occurred but wasn't completely verified. state_verified=false marks
the aggregate state uncertain; any state hashes in that receipt are expected
or last known evidence, not a fully applied receipt. Never feed it into
automatic rollback, retry, delete guesses, or restore broad configuration.
Keep the original plan and uncertain receipt private; pause all writers,
inspect actual current provider zone record ID/content and complete ordered
tunnel routes/version, compare approved actions and unrelated policy,
then obtain a newly reviewed exact recovery plan or manually reconcile through
the provider dashboard. A timeout does not prove a mutation failed.

Provider configuration read-back does not prove public DNS resolution,
HTTPS reachability, trusted-proxy route identity, backend denial or operator
deployment acceptance. Verify these separately from authorized endpoints
and retain receipts. No background automation or automatic publication
is enabled. Unsupported configurations, existing DNS replacement, general
mixed/public core runtime integration and actual host/provider acceptance
remain separate tasks.
