# Offline backend exposure audit (schema 1)

The host operator can review one application at a time without granting the
proxy or dashboard Docker, network-scanning, or firewall access:

```sh
python3 scripts/audit_backend_exposure.py < sanitized-manifest.json
```

Only provide a deliberately sanitized operator-created inventory, not raw Docker
inspect or environment/configuration output. This command reads bounded JSON
from stdin, never opens a configuration path, contacts a service, executes a
command or changes state. It reports only fixed check identifiers and states.

Example synthetic manifest:

```json
{
  "schema": 1,
  "snapshot": "fixture-1",
  "intended": {
    "backend_published": false,
    "backend_host_network": false,
    "proxy_listeners": [{"address":"192.0.2.10","port":8121}],
    "backend_networks": ["app-network"],
    "ipv6_enabled": false,
    "ingress_routes": [{"id":"local","kind":"lan","destination":"hotpot"}],
    "trusted_proxy_cidrs": ["127.0.0.1/32"],
    "firewall_order": true,
    "credential_refs": [
      {"id":"collector-ref","scope":"collector"},
      {"id":"policy-ref","scope":"policy"}
    ]
  },
  "observed": {},
  "required_probes": ["backend_healthy","proxy_healthy","backend_ipv4_denied","backend_ipv6_denied","lan_proxy_reachable","worker_connectivity"],
  "probes": {}
}
```

Populate `observed` with independently checked facts of the same shape:
- `backend_published`: any actual backend port publication; `backend_host_network`:
  whether any protected backend uses host networking.
- `proxy_listeners`: exact intended and observed host listener addresses and
  integer ports, including alternate interfaces and IPv6; list every listener
  for this application. Empty lists alone are not proof of reachability.
- `backend_networks`: stable sanitized network identifiers; include all actual
  backend attachments and explicitly approved worker connectivity.
- `ipv6_enabled`: actual backend network IPv6 configuration; if different from
  policy, fail. Both IPv4 and IPv6 denial evidence are mandatory even if IPv6 is
  configured off (check absence of alternate ingress).
- `ingress_routes`: sanitized opaque route ID, kind (`lan`, `cloudflare`,
  `reverse-proxy`, `other`), and destination (`hotpot`, `backend`, `unknown`).
  Enumerate all observed routes, including alternate tunnel and reverse-proxy
  origins. Direct or unknown destinations and ambiguous IDs fail.
- `trusted_proxy_cidrs`: exact canonical explicitly approved networks, inspected
  from effective configuration. Universal trust (`/0` or equivalent aggregate) fails even if intended.
- `firewall_order`: true only after independently verifying the effective
  blocking rule precedes permissive jumps/returns and preserves allowed worker
  paths; false on known unsafe order; omit in observed if not checked.
- `credential_refs`: opaque identifiers (not secret values or file paths), scope
  `collector` or `policy`. Include known `shared`, `admin`, or `unknown` scopes
  as findings, not secrets; shared reference IDs and excessive/missing scopes
  fail. Check cross-application reuse before classifying a reference as scoped.

Use a fresh snapshot identifier whenever any configuration or runtime topology
changes. Omit observations that cannot be established. Required probe names
include `backend_healthy`, `proxy_healthy`, `backend_ipv4_denied`, `backend_ipv6_denied`, `lan_proxy_reachable`
(if LAN ingress configured), `public_proxy_reachable` (if other ingress
configured), and `worker_connectivity` whenever workers/dependencies exist.
After actual authorized tests of each path, attach operator-supplied evidence
such as `"backend_ipv4_denied":{"snapshot":"fixture-1","passed":true}` to
`probes`. A denied connection must be interpreted in context: a stopped backend
is not evidence of isolation. Validate healthy backend and intended successful
paths independently. Never probe unknown infrastructure. Do not supply a passing
receipt when unable to verify; a different snapshot is rejected as stale.

`intended` means configuration only, `inspected` means the observation matches
policy, `unverified` means missing/current-generation probe evidence, `failed`
means mismatch or a negative receipt, and `verified` means all supplied facts
match and required operator receipts pass. Exit 0 is the latter, 1 is any other
valid report, 2 is invalid schema/input. No claim of independent test execution,
cryptographic attestation or cryptographic freshness is made. A healthy proxy,
matching inventory, or synthetically supplied receipt is not physical acceptance.
The report is only as reliable as the operator's evidence; retain raw evidence
privately and do not put actual host addresses or credentials in the repository.
This is the read-only audit engine; automatic sanitized discovery and managed
firewall observation belong to the separate host tooling. It does not infer
network reachability from configuration and cannot validate persistence across
Docker/Container Station restarts or host reboots by itself.
