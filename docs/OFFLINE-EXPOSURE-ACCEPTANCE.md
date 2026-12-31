# Backend exposure audit: offline fleet checks and acceptance checklist

The P0 tools intentionally do not grant the control plane a Docker socket,
host process access, secrets, firewall privileges, or unsupervised network
testing. Run these checks only with separately authorized host access and keep
operational evidence private.

## Offline host listener and credential-reference consistency

Run the checker with a private JSON input:

    python3 scripts/inspect_offline_exposure.py < offline-exposure.json

The checker does not execute commands or inspect the local machine. It accepts
numeric, process-free Linux ss TCP listening socket snapshots from separately
authorized host inspection, one for IPv4 and one for IPv6. The expected format
is the output of ss -H -ltn -4 and ss -H -ltn -6 respectively; do not use -p,
-e, or include process names, arguments, raw logs, or other host metadata.
If either family cannot be captured, use null for that family, not an empty
string. Empty means positively inspected and no rows. Unsupported output,
scope-qualified addresses, duplicate ambiguous sockets, and malformed
snapshots fail closed; no netstat or QNAP-specific parser is assumed.

Synthetic schema example:

    {
      "schema": 1,
      "sockets": {
        "ipv4": "LISTEN 0 128 192.0.2.10:8121 0.0.0.0:*\n",
        "ipv6": ""
      },
      "applications": [
        {
          "id": "fixture-app",
          "proxy_listeners": [{"address": "192.0.2.10", "port": 8121}],
          "backend_host_ports": [8080],
          "credential_refs": [
            {"id": "fixture-collector-ref", "scope": "collector"},
            {"id": "fixture-policy-ref", "scope": "policy"}
          ]
        }
      ]
    }

Describe every independently approved host TCP socket for protected services.
A mismatched or unexpected interface at a proxy port fails. Distinct
applications may deliberately use separate addresses on the same port, but
ambiguous identical bindings are rejected. List backend host ports that
should not have sockets; if a backend port also belongs to any approved proxy,
socket metadata alone cannot attribute it and the result remains unverified.
An independently observed wildcard does not equal a specific interface.
Host socket existence or absence does not identify an owning process, Docker
NAT/DNAT, namespace-local sockets, dual-stack v6only behavior, firewall policy
or remote reachability. Bridge proxy Docker NAT publications may not create
a host listener at all: include only host sockets actually expected by your
reviewed architecture, not blindly all Docker-published bindings.

Supply stable **opaque nonsecret** reference identifiers for observed
credentials across all apps. The same identifier must denote the same actual
credential reference in the fleet; choose distinct identifiers only for
independently known distinct references. Do not supply actual secrets, paths,
environment or credential values, even hashed values. Shared reference IDs
across apps, duplicated references across scopes within an app and excessive
or missing observed scopes fail. Set credentials to null if unknown; the fleet
cannot be marked inspected when any app lacks reference evidence. This cannot
detect equal credential values stored under different references, verify token
permissions or replace operator review of credential provenance.

The output lists fixed check names and statuses per input position, not app
identifiers, socket addresses, credential aliases or process information. Exit
0 indicates only all supplied structural checks inspected, 1 incomplete or
failed evidence, and 2 invalid input. It never returns verified protection.

## Compact operator acceptance checklist

Software CI and synthetic fixtures are not physical host acceptance:

1. Independently approve intended listener, backend, network/IPv6, worker,
   upstream and credential-scope policy. Preserve existing LAN URLs. Do not
   derive approval from the observed deployment.
2. Collect [authorized local Docker topology](DOCKER-TOPOLOGY-PROJECTION.md).
   Recollect after changes; compare exact current container identities,
   published mappings, network attachments and effective Compose overlays
   (without dumping raw Compose environment or credentials).
3. Inspect independent host socket snapshots as above, all alternate ingress
   and reverse-proxy/tunnel origins, trusted proxy CIDRs, opaque credential
   references, and effective firewall rules/order including allowed worker
   paths. Verify that provider routes target Hotpot, not direct backend.
4. Feed privately projected Compose/runtime and those independently inspected
   observations into the [topology collector](BACKEND-EXPOSURE-COLLECTOR.md).
   Resolve mismatches and missing evidence; note the snapshot digest.
5. Establish authorized source vantage for every test (backend-local, intended
   LAN client, intended public client, and worker/approved dependency paths).
   Use separately approved, bounded [endpoint observations](ENDPOINT-OBSERVATION.md)
   for exact endpoints only. Verify healthy backend/proxy and intended positive
   routes; then assess denied direct backend IPv4/IPv6 paths against positive
   health evidence and current host/firewall rules. A failed connection alone
   does not establish enforcement. Confirm TLS and genuine application route
   identity where applicable; an unauthenticated challenge alone is insufficient.
6. Supply only independently accepted snapshot-bound receipts to the
   [audit evaluator](BACKEND-EXPOSURE-AUDIT.md). Missing or stale evidence remains
   unverified. Re-collect and re-verify after Docker/Container Station restart
   and host reboot at an explicitly approved maintenance window; do not
   restart anything merely to perform an audit.
7. Accept production only when each required path has fresh positive evidence,
   the host's physical persistence and effective ACL/network policy are
   separately verified, and the operator explicitly approves. Retain the
   audit receipt privately. Do not publish topology or secrets in issues.

No tool in this checklist automatically applies or reconciles changes. Effective
Compose discovery and UI integration are separate management/control-plane work;
Cloudflare and firewall behavior must be checked on the actual supported host
and provider under explicit operator authorization.
