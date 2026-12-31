# Hotpot

<p align="center">
  <img src="docs/logo/hotpot-logo.png" alt="Hotpot logo" width="420">
</p>

[![CI](https://github.com/dwightmulcahy/hotpot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dwightmulcahy/hotpot/actions/workflows/ci.yml)
[![Release](https://github.com/dwightmulcahy/hotpot/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/dwightmulcahy/hotpot/actions/workflows/docker-publish.yml)
[![Releases](https://img.shields.io/badge/releases-view_latest-0969da?logo=github&logoColor=white)](https://github.com/dwightmulcahy/hotpot/releases/latest)
[![Issues](https://img.shields.io/badge/issues-view_open-0969da?logo=github&logoColor=white)](https://github.com/dwightmulcahy/hotpot/issues)
[![Docker Pulls](https://img.shields.io/docker/pulls/dwightmulcahy/hotpot?logo=docker)](https://hub.docker.com/r/dwightmulcahy/hotpot)
[![Docker Image Size](https://img.shields.io/docker/image-size/dwightmulcahy/hotpot/latest?logo=docker)](https://hub.docker.com/r/dwightmulcahy/hotpot/tags)
[![Platforms](https://img.shields.io/badge/platforms-linux%2Famd64%20%7C%20linux%2Farm64-2496ED?logo=docker&logoColor=white)](https://github.com/dwightmulcahy/hotpot/actions/workflows/docker-publish.yml)
[![Python](https://img.shields.io/badge/Python-3.12%20%7C%203.14-3776AB?logo=python&logoColor=white)](https://github.com/dwightmulcahy/hotpot/actions/workflows/ci.yml)
[![Dependabot](https://img.shields.io/badge/Dependabot-pip%20%7C%20Docker%20%7C%20Actions-025E8C?logo=dependabot&logoColor=white)](https://github.com/dwightmulcahy/hotpot/blob/main/.github/dependabot.yml)
[![SBOM](https://img.shields.io/badge/SBOM-enabled-2ea44f)](https://github.com/dwightmulcahy/hotpot/actions/workflows/docker-publish.yml)
[![Provenance](https://img.shields.io/badge/provenance-attested-2ea44f)](https://github.com/dwightmulcahy/hotpot/actions/workflows/docker-publish.yml)
[![Security Policy](https://img.shields.io/badge/security-policy-0969da?logo=github&logoColor=white)](https://github.com/dwightmulcahy/hotpot/security/policy)

Hotpot is a transparent HTTP/WebSocket reverse proxy, deception layer, bounded tarpit, and attack-intelligence service designed to sit in front of an existing Dockerized web application. Normal requests are forwarded unchanged. High-confidence probes are intercepted, classified, recorded, and answered by Hotpot instead of ever reaching the protected application.

```text
Internet -> host port -> Hotpot -> normal request -> existing app
                           |
                           +-> suspicious request
                                 |-> classify/fingerprint
                                 |-> update persistent offender history
                                 |-> deception or bounded tarpit
                                 `-> JSONL + SQLite intelligence
```

The protected application does not need code changes. Docker requires one networking change: its host-facing `ports:` mapping moves to Hotpot, while the application remains reachable on the Compose network.


## Repository layout

```text
hotpot/
├── .github/
│   ├── workflows/ci.yml
│   ├── workflows/docker-publish.yml
│   └── dependabot.yml
├── hotpot/                 # application code
├── profiles/               # deception/probe rules
├── tests/                  # unit + integration tests
├── .env.example
├── compose.example.yml
├── Dockerfile
├── Makefile
├── requirements.txt
├── CONTRIBUTING.md
├── SECURITY.md
└── README.md
```

## Repository and Docker image

The repository runs CI for pull requests and pushes to `main`, and publishes multi-platform Docker images when you push a semantic Git tag. GitHub Actions never creates Git tags for you.

Configure these GitHub Actions repository secrets:

- `DOCKERHUB_USERNAME` — Docker Hub username or organization name
- `DOCKERHUB_TOKEN` — Docker Hub access token with permission to push the `hotpot` repository

Then publish a release image with:

```bash
git tag v0.1.0
git push origin v0.1.0
```

That tag publishes Docker aliases `0.1.0`, `0.1`, `0`, and `latest`. The workflow builds both `linux/amd64` and `linux/arm64`.

## Quick start

If an application currently publishes `3000:3000`:

```yaml
services:
  myapp:
    image: your/existing-image:latest
    expose:
      - "3000"
    networks: [hotpot_backend]

  hotpot:
    build: ./hotpot
    ports:
      - "3000:8080"
    environment:
      HOTPOT_UPSTREAM: http://myapp:3000
      HOTPOT_ADMIN_TOKEN: ${HOTPOT_ADMIN_TOKEN:-}
    volumes:
      - ./hotpot-data:/data
    networks: [hotpot_backend]
```

Set a long random token in your shell or `.env` if you want to use the dashboard:

```bash
HOTPOT_ADMIN_TOKEN='replace-with-a-long-random-value'
docker compose up -d --build
```

## Attack intelligence

Every matched probe is enriched with:

- source IP
- method and path
- attack profile/rule/category
- scanner/tool classification when recognizable
- scanner family
- stable 16-character behavioral fingerprint
- severity score
- repeat-offender score
- escalation level
- effective action (`deceive` or `tarpit`)

Persistent state is stored in `/data/hotpot.sqlite3`. Human-readable append-only events remain available in `/data/events.jsonl`.

### Scanner classification

Hotpot recognizes common HTTP-facing scanner User-Agents including WPScan, Nikto, sqlmap, Nuclei, Acunetix, Nessus, OpenVAS/Greenbone, Gobuster, DirBuster, dirsearch, ffuf, zgrab, Censys, and Shodan. Unknown scripted clients are labeled conservatively rather than assumed to be a specific scanner.

Fingerprints combine method, matched attack category/path, scanner family, and a normalized User-Agent. Tool version numbers are normalized so a routine scanner upgrade does not create a completely different fingerprint.

## Repeat-offender escalation

Hotpot maintains a durable score and hit count for each source IP. The default policy has four levels:

| Level | Typical threshold | Behavior |
|---|---|---|
| 1 | first/low-score probes | use the rule's configured action |
| 2 | 3+ probes or score 10+ | force tarpit, up to 1.5× base lifetime |
| 3 | 10+ probes or score 30+ | force tarpit, up to 2.25× base lifetime |
| 4 | 20+ probes or score 60+ | force tarpit, up to 3× base lifetime |

Escalated lifetimes are capped by `HOTPOT_TARPIT_ESCALATED_MAX_SECONDS` (default `60`). Crucially, escalation **never bypasses the global tarpit semaphore**. If the tarpit pool is full, Hotpot immediately serves the deception response instead of queueing another attacker.

## Tarpit behavior

Defaults:

- maximum concurrent tarpits: 10
- initial delay: 1 second
- delay between 32-byte chunks: 2 seconds
- base maximum lifetime: 20 seconds
- maximum escalated lifetime: 60 seconds
- full tarpit pool: immediate fake response, no wait queue

This wastes scanner time while keeping Hotpot's own resource consumption bounded.

## Dashboard

With a read-capable `HOTPOT_COLLECTOR_TOKEN`, `HOTPOT_POLICY_TOKEN`, or legacy
`HOTPOT_ADMIN_TOKEN` configured, open:

```text
/_hotpot/dashboard
```

Send:

```text
Authorization: Bearer <your token>
```

The dashboard shows:

- total probe events
- unique attacking IPs
- top probe paths
- attack categories
- recognized scanner types
- top repeat offenders with score/escalation level
- top behavioral fingerprints
- recent attack activity

It is rendered server-side with no external JavaScript/CDN dependency.

### Intelligence JSON APIs

All require a read-capable bearer token:

```text
GET /_hotpot/status
GET /_hotpot/api/intelligence
GET /_hotpot/api/attacker?ip=203.0.113.7
```

`/_hotpot/api/attacker` returns the persistent summary and most recent events for one source address.

If no read-capable token is configured, these administration/intelligence endpoints
return `401`. This is intentional: Hotpot should not publicly expose its telemetry.
A collector token cannot update dashboard-managed policy; a policy token can.
`HOTPOT_ADMIN_TOKEN` remains a legacy full-access fallback.
`/_hotpot/health` remains public for container health checks.

## Profiles

Enabled by default:

- `wordpress`: WordPress install/login/XML-RPC/tree probes
- `secrets`: `.env`, config and credential locations
- `git`: Git/SVN metadata probes
- `php`: phpMyAdmin, PHPUnit RCE and common webshell names
- `generic`: admin/status and backup-file discovery

Profiles live under `profiles/` as TOML and support exact paths, prefixes, regexes, method restrictions, response status/content, and `deceive` or `tarpit` actions.

## Event storage and privacy

JSONL example:

```json
{"event":"deception","client_ip":"203.0.113.20","method":"GET","path":"/wp-admin/install.php","profile":"wordpress","rule":"wordpress-install","category":"wordpress-install","action":"tarpit","scanner":"WPScan","scanner_family":"wordpress-scanner","fingerprint":"b922c192e53318ca","severity":3,"escalation_level":2,"attacker_score":12}
```

Request bodies and submitted credentials are intentionally **not** stored. Hotpot is an attack telemetry system, not a credential-collection system.

## Built-in endpoints

- `GET /_hotpot/health` — public container health endpoint
- `GET /_hotpot/status` — authenticated runtime + intelligence summary
- `GET /_hotpot/dashboard` — authenticated human dashboard
- `GET /_hotpot/api/intelligence` — authenticated intelligence snapshot
- `GET /_hotpot/api/attacker?ip=...` — authenticated per-IP history

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `HOTPOT_UPSTREAM` | required | Upstream service URL |
| `HOTPOT_BIND` | `0.0.0.0` | Listen address |
| `HOTPOT_PORT` | `8080` | Listen port |
| `HOTPOT_PROFILES` | `wordpress,secrets,git,php,generic` | Enabled profiles when not using the app registry |
| `HOTPOT_APP_REGISTRY` | unset | Optional `apps.toml`; when set, the matching instance's name/profiles/scoped credential references are authoritative |
| `HOTPOT_DATA_DIR` | `/data` | Persistent JSONL/SQLite directory |
| `HOTPOT_MAX_REQUEST_BODY` | `8388608` | Maximum proxied request body |
| `HOTPOT_UPSTREAM_TIMEOUT` | `60` | Upstream timeout seconds |
| `HOTPOT_TRUST_FORWARDED_FOR` | `false` | Trust X-Forwarded-For only behind a proxy you control |
| `HOTPOT_TARPIT_ENABLED` | `true` | Enable tarpit actions |
| `HOTPOT_TARPIT_MAX_CONCURRENT` | `10` | Hard concurrent tarpit cap |
| `HOTPOT_TARPIT_INITIAL_DELAY` | `1.0` | Initial delay seconds |
| `HOTPOT_TARPIT_CHUNK_DELAY` | `2.0` | Delay between streamed chunks |
| `HOTPOT_TARPIT_MAX_SECONDS` | `20` | Base tarpit lifetime |
| `HOTPOT_TARPIT_ESCALATED_MAX_SECONDS` | `60` | Hard upper bound after repeat-offender escalation |
| `HOTPOT_COLLECTOR_TOKEN` | unset | Read-only status/event/intelligence credential; supports `_FILE` |
| `HOTPOT_POLICY_TOKEN` | unset | Read + policy-sync credential; supports `_FILE` |
| `HOTPOT_ADMIN_TOKEN` | unset | Legacy full-access credential/fallback; supports `_FILE` |
| `HOTPOT_ALLOW_CIDRS` | unset | Comma-separated trusted IPs/CIDRs that bypass deception |
| `HOTPOT_RETENTION_DAYS` | `30` | SQLite/JSONL probe-event retention |
| `HOTPOT_ATTACKER_RETENTION_DAYS` | `90` | Inactive attacker-summary retention |
| `HOTPOT_HOUSEKEEPING_INTERVAL_SECONDS` | `21600` | Cleanup interval (minimum 300 seconds) |
| `HOTPOT_NOTIFY_MIN_LEVEL` | `3` | Minimum escalation level that can alert |
| `HOTPOT_NOTIFY_COOLDOWN_SECONDS` | `3600` | Repeat alert cooldown per source IP |
| `HOTPOT_NOTIFY_WEBHOOK_URL` | unset | Optional JSON webhook destination |
| `HOTPOT_NOTIFY_WEBHOOK_BEARER` | unset | Optional webhook bearer token |
| `HOTPOT_SMTP_HOST` | unset | Optional SMTP server |
| `HOTPOT_SMTP_PORT` | `587` | SMTP port |
| `HOTPOT_SMTP_STARTTLS` | `true` | Upgrade SMTP connection with STARTTLS |
| `HOTPOT_SMTP_USERNAME` | unset | Optional SMTP username |
| `HOTPOT_SMTP_PASSWORD` | unset | Optional SMTP password/app password |
| `HOTPOT_SMTP_FROM` | unset | Alert sender address |
| `HOTPOT_SMTP_TO` | unset | Comma-separated alert recipients |

## Client IPs

Hotpot supplies `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` to the protected application. Some applications must explicitly trust proxy headers before using the original client IP. Incoming identity headers are stripped and canonical values reconstructed for HTTP and WebSocket requests; only a verified Cloudflare peer and valid identity can produce forwarded `CF-Connecting-IP` or `CF-Worker`. Invalid trusted-proxy identity is rejected rather than allowing the proxy address to bypass an allowlist. Duplicate or invalid forwarded scheme values fall back to the local connection scheme. Direct mode ignores all forwarded identity and scheme claims. A trusted TCP peer is an authority: if loopback is trusted, other processes on the host can assert proxy identity. Keep trusted ingress confined to the intended proxy and direct LAN peers outside trusted CIDRs; use isolated listener/network paths if these boundaries cannot be guaranteed. Upstream applications must validate their own authentication credentials and must not trust arbitrary client-supplied headers.

Do **not** enable `HOTPOT_TRUST_FORWARDED_FOR` when Hotpot is directly exposed to the Internet. Otherwise clients can spoof their logged source address.

## Security posture

The example Compose hardening uses a non-root image user, read-only root filesystem, `no-new-privileges`, all Linux capabilities dropped, and a small writable tmpfs. Hotpot needs no Docker socket, `NET_ADMIN`, privileged mode, host networking, SSH keys, protected application files, or application secrets.

SQLite and JSONL are the only durable writable state and belong under `/data`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Scope

Hotpot proxies HTTP and WebSocket traffic. TLS termination remains intentionally outside Hotpot. Keeping certificate/key management out of the deception container reduces its privileges and blast radius.

## CIDR allowlist

Trusted clients can bypass all deception and tarpit rules while still passing transparently to the protected application. Configure individual addresses and/or networks as a comma-separated list:

```yaml
HOTPOT_ALLOW_CIDRS: "192.168.1.0/24,10.20.30.40,2001:db8::/32"
```

Allowlisting happens against the client IP Hotpot has determined for the request. When Hotpot is directly Internet-facing, leave `HOTPOT_TRUST_FORWARDED_FOR=false`. If Hotpot sits behind a reverse proxy you control, enable forwarded-IP trust there and ensure untrusted clients cannot connect directly to Hotpot.

The allowlist affects only attack/deception routing. It does **not** bypass bearer authentication on the Hotpot administration endpoints.

## Retention and database housekeeping

Hotpot now cleans both durable intelligence stores automatically:

- SQLite probe events: 30 days by default
- JSONL probe events: 30 days by default
- inactive attacker summaries: 90 days by default
- orphaned notification cooldown records: removed automatically
- SQLite WAL: checkpointed/truncated after cleanup
- housekeeping interval: every 6 hours by default

Cleanup also runs once at startup. Relevant settings:

```yaml
HOTPOT_RETENTION_DAYS: "30"
HOTPOT_ATTACKER_RETENTION_DAYS: "90"
HOTPOT_HOUSEKEEPING_INTERVAL_SECONDS: "21600"
```

Malformed or legacy JSONL lines without a parseable timestamp are preserved rather than deleted blindly.

Housekeeping counters appear in `/_hotpot/status` under runtime stats, including runs, deleted rows/lines, and errors.

## Escalation notifications

Notifications are off until at least one delivery channel is configured. By default Hotpot alerts when an attacker reaches escalation level 3 or 4.

Hotpot persists notification state in SQLite. Repeated level-3 activity is suppressed for the configured cooldown (default one hour), while promotion from level 3 to level 4 triggers an immediate new alert even inside that cooldown.

```yaml
HOTPOT_NOTIFY_MIN_LEVEL: "3"
HOTPOT_NOTIFY_COOLDOWN_SECONDS: "3600"
```

### Generic webhook

Configure any HTTP endpoint that accepts JSON POSTs:

```yaml
HOTPOT_NOTIFY_WEBHOOK_URL: "https://example.invalid/hotpot-alert"
HOTPOT_NOTIFY_WEBHOOK_BEARER: "optional-secret-token"
```

Payload shape:

```json
{
  "source": "hotpot",
  "event": {
    "client_ip": "203.0.113.20",
    "path": "/wp-admin/install.php",
    "scanner": "WPScan",
    "category": "wordpress-install",
    "escalation_level": 3,
    "attacker_score": 34
  }
}
```

If `HOTPOT_NOTIFY_WEBHOOK_BEARER` is set, Hotpot sends it as `Authorization: Bearer ...`.

### SMTP email

Email can be enabled independently of the webhook:

```yaml
HOTPOT_SMTP_HOST: "smtp.example.com"
HOTPOT_SMTP_PORT: "587"
HOTPOT_SMTP_STARTTLS: "true"
HOTPOT_SMTP_USERNAME: "hotpot@example.com"
HOTPOT_SMTP_PASSWORD: "use-a-secret-or-app-password"
HOTPOT_SMTP_FROM: "hotpot@example.com"
HOTPOT_SMTP_TO: "admin@example.com,security@example.com"
```

SMTP credentials are used only for delivery and are not written to attack logs or SQLite.


## Multi-app registry and centralized intelligence

For multi-app deployments, use `hotpot-apps.toml` as the control-plane source of
truth while keeping one isolated Hotpot core per protected application. The registry
holds each app's identity, enabled profiles, dashboard URL, deployment service,
Cloudflare targets and scoped credential-file references.

The centralized dashboard still ingests events from **all** configured applications.
Every event is stored with its `instance_id`, so Hotpot keeps per-app views while
also correlating attackers and campaigns across applications.

Compose continues to own the traffic-specific wiring for each core:
`HOTPOT_INSTANCE_ID`, `HOTPOT_PORT`, and `HOTPOT_UPSTREAM`. On QNAP, managed
core/dashboard services use `io.hotpot.*` labels so the rollout helper does not
depend on service naming conventions.

Existing QNAP deployments can be converted with the included read-only-first
migration helper:

```bash
python3 scripts/migrate_qnap_registry.py          # preview only
python3 scripts/migrate_qnap_registry.py --apply  # back up + stage migration

# Rehearse against a copied QNAP config tree without touching the NAS:
python3 scripts/migrate_qnap_registry.py \
  --snapshot-root ~/Projects/hotpot-qnap-migrated
```

After the registry-aware images are verified, use `--retire-legacy` to preview and
then explicitly remove the old shared-admin/JSON fallbacks.

See [App registry and multi-app deployment](docs/app-registry.md) and
[QNAP deployment and upgrades](docs/QNAP_UPGRADES.md).

## Cloudflare Tunnel mode

Hotpot can sit directly behind `cloudflared` and use Cloudflare's `CF-Connecting-IP`
header as the attacker identity while retaining the local `cloudflared` address as
`proxy_ip`.

Use:

```yaml
HOTPOT_CLIENT_IP_MODE: cloudflare
HOTPOT_TRUSTED_PROXY_CIDRS: 172.30.0.0/24
```

Cloudflare mode intentionally **fails closed at startup** if no trusted proxy CIDR is
configured. Hotpot will only honor `CF-Connecting-IP` when the actual TCP peer belongs
to `HOTPOT_TRUSTED_PROXY_CIDRS`; otherwise it ignores the header and records the peer
address. This prevents a direct client from forging Cloudflare headers to poison
attacker history or influence allowlist decisions.

The recommended Docker layout is:

```text
Internet
   |
Cloudflare edge
   |
Cloudflare Tunnel
   |
cloudflared  (trusted proxy network)
   |
Hotpot       (no host port)
   |
application  (private backend network)
```

See [`compose.cloudflare.example.yml`](compose.cloudflare.example.yml) for a complete
example with a deterministic Docker subnet. In the Cloudflare dashboard, set the
published application's Service URL to `http://hotpot:8080` when `cloudflared` and
Hotpot share the same Docker network.

Probe events in this mode include both identities:

```json
{
  "client_ip": "203.0.113.42",
  "proxy_ip": "172.30.0.10",
  "client_ip_source": "cf-connecting-ip",
  "trusted_proxy": true
}
```

### Client IP modes

- `direct` — default; always use the TCP peer and ignore forwarding headers.
- `cloudflare` — trust `CF-Connecting-IP` only from configured trusted proxy CIDRs.
- `x-forwarded-for` — Walk a single valid `X-Forwarded-For` chain from right to left, trusting only explicitly configured proxy CIDRs. The first untrusted hop is the client; a chain containing only trusted proxy addresses has no independently established client and is rejected.

The older `HOTPOT_TRUST_FORWARDED_FOR` switch has been replaced by these explicit modes
because blindly trusting forwarded headers is unsafe.
### Optional mixed LAN and Cloudflare listeners

A single listener in Cloudflare mode already treats non-trusted TCP peers as
direct clients. Use it only when the actual proxy peer is distinguishable
from LAN peers for every request. NAT, a host relay or a shared host-local
network may make this assumption incorrect. Never trust a whole LAN or Docker
gateway to compensate for lost peer identity.

For stronger separation, the opt-in [mixed-ingress Compose example](compose.mixed-ingress.example.yml)
uses two unprivileged Hotpot cores for the same backend: the direct-mode core
owns the existing LAN address/port and the Cloudflare-mode core has no published
port and binds only the dedicated tunnel frontend address. Point the tunnel origin
at `http://hotpot-cloudflare:8080`; only the explicit cloudflared /32 is trusted.
The backend is not published. Each core has separate writable telemetry, instance
identity and optional admin token. Review subnet conflicts, actual bind addresses,
application dependencies and required outbound access before adapting this
example; an internal backend network may not fit every application. Binding a host
address is not a substitute for restricting authorized source CIDRs in the host firewall.

On a host-networked QNAP with an existing cloudflared, an equivalent *operator*
configuration uses two separately configured core containers: LAN
`HOTPOT_BIND=<existing NAS LAN address>`, `HOTPOT_PORT=<existing LAN port>`,
`HOTPOT_CLIENT_IP_MODE=direct`, empty trusted CIDRs; tunnel-only
`HOTPOT_BIND=127.0.0.1`, `HOTPOT_PORT=<different unused local port>`,
`HOTPOT_CLIENT_IP_MODE=cloudflare`, `HOTPOT_TRUSTED_PROXY_CIDRS=127.0.0.1/32`.
Use the existing backend URL in each container, separate instance IDs, scoped
credentials and independent data directories. Override the LAN container
health check to probe its explicit bind address (the image default probes
loopback). The loopback listener still trusts **every** process able to
connect locally: it is not process-level isolation. Prefer the dedicated
bridge topology when untrusted host-local workloads exist. Verify actual
peer addresses, firewall ordering, both existing URLs, direct backend denial
and internal worker access after operator-approved migration; the example
does not install any rules or open ports automatically.

Identity processing treats IPv4-mapped IPv6 addresses as IPv4. Use canonical
IPv4 CIDRs in trusted proxy, static allowlist and dynamic allow policies; a
static mapped IPv6 CIDR is rejected at startup rather than silently widening
its trust scope. Review any historical dynamic mapped CIDRs before migrating
them to explicit IPv4 ranges. A header named by any `Connection` field is
hop-by-hop, not a verified identity or scheme assertion. A Cloudflare Access
JWT assertion is forwarded only from verified Cloudflare ingress when unique
and not Connection-nominated; the protected application must still validate
its signature, issuer, audience and expiry. Unsigned Access identity headers
and Access service credentials are not forwarded. A direct or generic XFF
client needing application authentication should use the application's normal
authentication mechanism instead of Cloudflare-specific identity headers.
