# App registry and multi-app deployment

Hotpot can protect many applications while keeping one isolated core proxy per
application. The central dashboard aggregates events from every core. The app
registry is the source of truth that joins those two layers without turning the
traffic path into one shared proxy.

## What belongs in the registry

A registry entry can define:

- stable application ID and display name;
- enabled deception profiles;
- the core URL used by the dashboard;
- the Compose service used in deployment plans;
- Cloudflare zone and hostnames; and
- file paths for the app's read-only collector token and policy-management token.

Traffic-specific values stay in Compose:

- `HOTPOT_INSTANCE_ID`;
- `HOTPOT_PORT`; and
- `HOTPOT_UPSTREAM`.

This lets Hotpot answer two different questions cleanly: Compose says **where this
container sends traffic**; `apps.toml` says **which protected application this
container represents and how the control plane manages it**.

## Example

```toml
[[apps]]
id = "app-one"
name = "Example App One"
profiles = ["wordpress", "secrets", "git", "php", "generic"]

[apps.dashboard]
url = "http://127.0.0.1:18081"

[apps.deployment]
service = "security-gateway-one"

[apps.cloudflare]
zone_id = "REPLACE_ZONE_ID"
hosts = ["app-one.example.com"]

[apps.credentials]
collector_token_file = "/run/secrets/app-one/collector_token"
policy_token_file = "/run/secrets/app-one/policy_token"
```

Set `HOTPOT_APP_REGISTRY=/config/apps.toml` in every registry-managed core and in
the centralized dashboard.

When a core starts in registry mode, `HOTPOT_INSTANCE_ID` must match exactly one
registry entry. The registry's name and profiles become authoritative. A missing
instance or a registry entry without profiles fails closed at startup rather than
silently applying a generic profile set.

## Scoped credentials

Collector and policy credentials have separate scopes:

- the **collector token** can read status/event/intelligence endpoints but cannot
  change policy;
- the **policy token** can read and update the core policy endpoint;
- `HOTPOT_ADMIN_TOKEN` remains a legacy full-access fallback for migration and
  simple single-core deployments.

Keep the two tokens different.

A QNAP host can use this layout:

```text
/share/Data/config/cloudflared/
├── hotpot-apps.toml
├── hotpot.env
├── dashboard.env
└── secrets/
    ├── dashboard_token
    ├── cloudflare_api_token
    ├── app-one/
    │   ├── collector_token
    │   └── policy_token
    └── app-two/
        ├── collector_token
        └── policy_token
```

Each core should receive **only its own** credential directory:

```yaml
volumes:
  - /share/Data/config/cloudflared/hotpot-apps.toml:/config/apps.toml:ro
  - /share/Data/config/cloudflared/secrets/app-one:/run/secrets/app-one:ro
```

The centralized dashboard needs all app credential files, so it receives the
read-only root:

```yaml
volumes:
  - /share/Data/config/cloudflared/hotpot-apps.toml:/config/apps.toml:ro
  - /share/Data/config/cloudflared/secrets:/run/secrets:ro
```

This matters for containment: compromising one core does not automatically expose
credentials for every other core.

## Compose labels

Use labels to identify managed services independently of their Compose names:

```yaml
labels:
  - "io.hotpot.managed=true"
  - "io.hotpot.role=core"
  - "io.hotpot.instance-id=app-one"
```

For the dashboard:

```yaml
labels:
  - "io.hotpot.managed=true"
  - "io.hotpot.role=dashboard"
```

The QNAP rollout helper discovers those labels from running containers in the
selected Compose project. Nonstandard service names therefore work normally.
Explicit service overrides remain available, and `hotpot-*` naming remains a
legacy migration fallback.

## Central event aggregation does not change

Each core still stores its own local event stream and durable attacker state. The
dashboard polls every registry app's authenticated event API and stores the combined
stream in `dashboard.sqlite3` with the app's `instance_id`.

That preserves both views:

- **per app:** attacks, health, profiles, upstream status and policy for one core;
- **global:** unique attackers, cross-app campaigns, top paths/categories/scanners,
  response recommendations and enforcement state across all protected apps.

Separate traffic plane, centralized intelligence.

## Reviewing a QNAP migration completely offline

The migration can be exercised against a local copy of `/share/Data/config/cloudflared` before any live QNAP file is changed.

Copy the configuration tree to an untouched local directory. The trailing slash on the remote source is intentional:

```sh
mkdir -p ~/Projects/hotpot-qnap-original
rsync -av \
  USER@QNAP_HOST:/share/Data/config/cloudflared/ \
  ~/Projects/hotpot-qnap-original/
```

Hotpot event databases and GeoIP data are not required for this configuration migration. They may be excluded if large, but keep every Compose/env file and the `secrets/` tree referenced by the deployment.

Make a disposable working copy:

```sh
cp -a ~/Projects/hotpot-qnap-original ~/Projects/hotpot-qnap-migrated
```

From the Hotpot repository, preview the migration:

```sh
python3 scripts/migrate_qnap_registry.py \
  --snapshot-root ~/Projects/hotpot-qnap-migrated
```

`--snapshot-root` means that local directory represents `/share/Data/config/cloudflared`. For Compose validation only, the script creates temporary files where QNAP absolute paths are remapped into the snapshot. The actual reviewed `docker-compose.yml` keeps the real QNAP paths, such as `/share/Data/config/cloudflared/hotpot-apps.toml`, so it remains suitable for copying back to the NAS.

Preview mode is read-only. To apply the migration only to the working copy:

```sh
python3 scripts/migrate_qnap_registry.py \
  --snapshot-root ~/Projects/hotpot-qnap-migrated \
  --apply
```

Snapshot apply is fail-closed: Compose/env/registry/backups/scoped secrets must all stay under `--snapshot-root`. An output path outside the snapshot is rejected. The only Docker action used is `docker compose config`; snapshot mode never runs `up`, `down`, `pull`, `restart`, `stop`, or other lifecycle commands.

Compare the trees with:

```sh
diff -ru ~/Projects/hotpot-qnap-original ~/Projects/hotpot-qnap-migrated
```

Or initialize Git in the working copy for review. **Do not blindly `git add .`**: copied secrets and legacy env files can contain real production credentials. The terminal diff is redacted, but the snapshot files themselves intentionally contain the real values needed to faithfully rehearse the NAS configuration.

If the live QNAP config root is different, use `--qnap-config-root /your/qnap/config/path` together with `--snapshot-root`.

After local review, still run the migration on the NAS in preview mode before applying it; the live files may have changed since the snapshot was copied.

## Migrating an existing QNAP deployment

The repository includes `scripts/migrate_qnap_registry.py` specifically for an
existing QNAP/Container Station deployment. It reads the **current** Compose
configuration through `docker compose config --format json`, combines that with
`hotpot.env` and `dashboard.env`, and builds the registry from the configuration
that is actually in use.

The defaults match the standard QNAP layout:

```text
/share/Data/config/cloudflared/docker-compose.yml
/share/Data/config/cloudflared/hotpot.env
/share/Data/config/cloudflared/dashboard.env
/share/Data/config/cloudflared/hotpot-apps.toml
/share/Data/config/cloudflared/secrets/
```

### Stage 1: preview

Run the migration tool **without** `--apply` first:

```sh
python3 scripts/migrate_qnap_registry.py
```

Plan mode is read-only. It:

- discovers every current Hotpot core by its effective
  `HOTPOT_INSTANCE_ID`/`HOTPOT_UPSTREAM`;
- reads the existing dashboard instance and Cloudflare target maps;
- preserves per-service profile differences;
- shows the proposed registry, Compose changes and env changes;
- redacts token/password/bearer values from displayed diffs;
- validates the proposed Compose file with `docker compose config -q`; and
- does **not** create credentials, replace files or restart containers.

If your files live somewhere else, pass explicit paths:

```sh
python3 scripts/migrate_qnap_registry.py \
  --compose /path/to/docker-compose.yml \
  --hotpot-env /path/to/hotpot.env \
  --dashboard-env /path/to/dashboard.env \
  --secrets-dir /path/to/secrets
```

### Stage 2: stage the registry/scoped credentials

After reviewing the plan:

```sh
python3 scripts/migrate_qnap_registry.py --apply
```

This stage:

1. creates a timestamped backup under
   `/share/Data/config/cloudflared/hotpot-migration-backups/`;
2. creates `hotpot-apps.toml`;
3. generates a unique collector token and policy token for every app;
4. copies supported shared core secret values such as SMTP/webhook credentials into
   each app's scoped secret directory when needed;
5. changes each core from the broad `/run/secrets` mount to only that app's
   secret directory;
6. mounts the registry into every core and the dashboard;
7. adds the `io.hotpot.*` discovery labels;
8. adds service-specific secret-file overrides so existing notification settings
   continue to work;
9. validates the final Compose configuration; and
10. automatically restores the backed-up configuration if the apply fails.

The script never prints generated credential values and writes scoped secret files
with mode `0600`. When the Compose services use a numeric `user:`, the migration
also checks that those files can be owned/read by that container user.

**Stage 2 does not restart anything.**

For rollback safety, it intentionally leaves the old
`HOTPOT_ADMIN_TOKEN`, `HOTPOT_PROFILES`,
`HOTPOT_DASHBOARD_INSTANCES`, and `HOTPOT_CLOUDFLARE_TARGETS` settings in place.
Registry-aware images prefer the new configuration, but the old images can still
restart while the rollout is in progress.

### Stage 3: roll out the registry-aware images

Do not apply the migration until the core/dashboard image you intend to deploy
contains app-registry support.

Preview the normal controlled rollout:

```sh
scripts/qnap-upgrade.sh \
  --compose /share/Data/config/cloudflared/docker-compose.yml \
  --tag YOUR_NEW_TAG \
  --dry-run
```

Then perform it:

```sh
scripts/qnap-upgrade.sh \
  --compose /share/Data/config/cloudflared/docker-compose.yml \
  --tag YOUR_NEW_TAG
```

The existing QNAP helper recreates cores one at a time, health-gates each one and
recreates the dashboard last.

Before continuing, verify:

- every core is healthy;
- expected/remote instance IDs match;
- the dashboard is receiving new events from multiple apps;
- global-policy fingerprint state is sane;
- each app reports scoped collector/policy credentials; and
- Policy reports the desired/applied revisions in sync.

### Stage 4: retire the legacy fallbacks

Only after the new deployment has been verified, preview cleanup:

```sh
python3 scripts/migrate_qnap_registry.py --retire-legacy
```

Then apply it:

```sh
python3 scripts/migrate_qnap_registry.py --retire-legacy --apply
```

This creates another timestamped backup and removes the old shared admin credential,
shared profile setting, dashboard instance JSON and Cloudflare target JSON from the
active configuration. It also removes now-redundant per-service legacy name/profile
overrides.

Run the controlled QNAP rollout one more time so the running containers drop the
legacy credentials from their process environment:

```sh
scripts/qnap-upgrade.sh \
  --compose /share/Data/config/cloudflared/docker-compose.yml \
  --tag YOUR_NEW_TAG
```

This two-stage cutover is deliberate: a configuration edit never takes away the old
restart path before the new image has proven it can read the registry.

### What the migration tool will not do

It will not:

- restart, stop or remove containers;
- run `docker compose down`;
- change Cloudflare itself;
- delete the original shared secret files;
- print existing or generated credential values; or
- overwrite a conflicting existing scoped secret file.

If it finds an ambiguous configuration—for example multiple legacy secret roots,
unknown dashboard apps, invalid IDs, or a referenced secret file it cannot safely
copy—it fails before modifying the deployment.

## Compatibility and rollback

The dashboard still accepts the legacy instance and Cloudflare JSON variables when
`HOTPOT_APP_REGISTRY` is not configured. Cores still accept the legacy environment
profile list and admin token when they are not running in registry mode.

The automated migration deliberately keeps those fallbacks through the first
registry-aware rollout. If the new image must be rolled back at that point, restore
the timestamped configuration backup and use the previous image tag with
`qnap-upgrade.sh`.

`--retire-legacy --apply` creates a second backup before removing the fallbacks.
The original shared secret files are not deleted automatically, so an operator can
restore an earlier configuration without having to reconstruct credential files.

That fallback is intentional for migration and rollback. It should not be treated as
the preferred multi-app configuration after the registry cutover is complete.


## Optional version 2 desired deployment metadata

Set `schema_version = 2` at the top of the TOML to opt into the versioned
desired-state model. Existing unversioned registries remain version 1; their
fields, QNAP migration output and legacy environment fallback are unchanged.
Version 2 entries may continue to omit desired metadata.

For example, the following tables belong to an existing `[[apps]]` entry with
its usual dashboard URL and optional Cloudflare/credential references. Use
synthetic addresses here; determine your own actual network settings separately.

```toml
[apps.deployment]
service = "hotpot-demo"

[apps.deployment.desired]
project = "demo"
backend_service = "web"
backend_protocol = "http"
backend_port = 8080
network = "demo-net"
backend_address = "172.20.0.25" # optional; omit for service-name routing
workers = ["worker"]            # optional services in the same project
health_path = "/health"         # optional, defaults to /
tunnel_id = "example-tunnel"    # only with a trusted-proxy listener and Cloudflare target

[[apps.deployment.desired.listeners]]
address = "192.0.2.10"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]

[[apps.deployment.desired.listeners]]
address = "127.0.0.1"
port = 18120
ingress = "trusted-proxy"
```

This version accepts explicit LAN listeners with scoped same-family CIDRs and
loopback trusted-proxy listeners with a tunnel reference, including mixed
ingress via distinct listeners. Wildcard bindings are deliberately unsupported.
The loader validates identifiers, endpoints, worker/core separation, tunnel
references and conflicting addresses, ports, service references and Cloudflare
hostnames. Unexpected fields in desired/listener tables are rejected without
echoing contents. Do not place credentials, container environment variables,
arbitrary URLs or commands in desired metadata; keep scoped credential references
in the existing credentials table.

These fields are **desired metadata only**, not observed Docker state or proof of
isolation; they do not change the currently running proxy, dashboard or firewall.
Compose remains authoritative for actual traffic wiring and application-owned
settings. The future host-side planner must independently resolve project,
service, network and dependency references, verify effective configuration, and
check the real network/port allocation before applying anything. Version 2 is
not itself a Compose migration or deployment approval.


### Separate ingress core planning records

The optional `[[apps.deployment.desired.ingress_cores]]` records describe
**two distinct core instances for one shared backend**. The existing app
identity, deployment service, dashboard URL and credential references must
exactly match the LAN core; the trusted-proxy core uses its own ID, service,
dashboard URL and credential directory.

For mixed ingress, use exactly one LAN and one trusted-proxy listener and
associate each listener with one core. Host-mode trusted ingress still binds
loopback. For a dedicated bridge, the trusted-proxy listener may use
`scope = "private-network"`, an explicitly distinct `network` name, a
concrete RFC1918 IPv4 address and exact trusted peer `trusted_peer` (a
different RFC1918 IPv4 address with /32 mask). This does not authorize
publishing the private listener or accepting broad network trust. Actual
bridge membership, peer identity, no host port publication and backend
isolation still require independent verification.

For example, with an existing primary app ID `demo-lan`, deployment service
`gateway-lan`, dashboard URL `http://gateway-lan:18081` and separate scoped
collector/policy paths under `/run/secrets/demo-lan/`, configure two desired
listeners and core records as follows (synthetic addresses):

```toml
[[apps.deployment.desired.listeners]]
address = "192.0.2.10"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]

[[apps.deployment.desired.listeners]]
address = "172.21.0.5"
port = 8080
ingress = "trusted-proxy"
scope = "private-network"
network = "tunnel-net"
trusted_peer = "172.21.0.4/32"

[[apps.deployment.desired.ingress_cores]]
id = "demo-lan"
service = "gateway-lan"
dashboard_url = "http://gateway-lan:18081"
collector_token_file = "/run/secrets/demo-lan/collector"
policy_token_file = "/run/secrets/demo-lan/policy"
listener_address = "192.0.2.10"
listener_port = 8120

[[apps.deployment.desired.ingress_cores]]
id = "demo-public"
service = "gateway-public"
dashboard_url = "http://gateway-public:18081"
collector_token_file = "/run/secrets/demo-public/collector"
policy_token_file = "/run/secrets/demo-public/policy"
listener_address = "172.21.0.5"
listener_port = 8080
```

For mixed ingress there must be exactly two distinct core IDs, services, dashboard URLs and
one-to-one listener references; both sets of credential references must be
scoped under their own instance ID and must not conflict with any other app
scope. Dedicated trusted network and peer identities must not collide with
backend or other listener identities. No tokens, live data or raw environment
values belong in the records.

**Default fail-closed:** `parse_app_registry` validates this representation.
`load_app_registry` still refuses separate-core metadata rather than partially
activating the primary. Only the separately explicit core-startup and
loopback status-only consumer opt-ins may read it; operational dashboard
policy/action integration and effective Compose/network validation remain
pending. Previously valid single-core metadata remains unchanged.


### Actual bind versus LAN publication; explicit public-only profile

The `listener_address` and `listener_port` on an ingress core identify its
desired listener record. For a bridge-mode LAN core that record describes
the **host publication**, not an address available inside the container.
To make the actual bind explicit, add all four fields to the LAN core
record. For example, for a listener record `192.0.2.10:8120`:

```toml
network_mode = "bridge"
bind_address = "172.20.0.6"
bind_port = 8080
bind_network = "backend-net"
```

The bind is a distinct concrete RFC1918 IPv4 address on the application's
declared backend bridge, not a wildcard and not the backend service's address,
trusted peer, another listener or other core address. The generated Docker
publishing mapping must be reviewed as exactly host `192.0.2.10:8120` to
this sole LAN core's `172.20.0.6:8080/tcp`; subnet/address ownership, bridge
attachments and actual Compose/NAT configuration are independent checks.
The status-only dashboard URL must point directly to the actual literal
bind address and port, not an assumed DNS alias or host publication.

Host-mode records require actual bind and listener equality and no bridge
network. Trusted bridge records require actual bind/network equality with
their dedicated private listener; they have no Docker host publication.
Existing records without the new fields keep their original host/private
scope normalization. No wildcard or unsupported network mode is inferred.

An intentional tunnel-only plan may set `public_only = true` under
`[apps.deployment.desired]`. This is not inferred from a missing LAN
listener. It requires exactly one explicit trusted-proxy listener and one
core record, with that trusted core matching the primary application's
identity, service, dashboard URL and own credentials. The existing tunnel
reference and Cloudflare target are still required. It defines no LAN
listener or published Docker host port. Both the trusted private bridge
and the canonical host-local loopback variant are supported logically;
the latter has no external listener publication. Actual tunnel route
and peer isolation, subnet allocation and explicit public-exposure
approval remain required before generating/applying runnable deployment.

These fields correct logical runtime binding only. They do not automatically
publish an application, open a host port, enable the core or status-only
dashboard flags, grant policy write access, or prove physical isolation.
