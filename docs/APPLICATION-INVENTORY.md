# Read-only Applications inventory

The authenticated dashboard now links to **Applications** at `/applications`.
Search by registry name or application ID, sort by name/ID/registration, and
filter by registration, discovery needs-input, reported backend publication,
or unknown backend health. This is a GET-only view and has no deployment
controls, Docker socket, shell commands, additional network requests, or
host management permission.

Registration is the intended configuration from the existing TOML registry
(or legacy dashboard instance JSON), not verified backend protection. It lists
the configured service identity, when known. The collector status and backend
probe are projected from the dashboard's existing cache only while the cache
and probe timestamp are recent (the threshold is three refresh intervals,
between 60 and 600 seconds). Missing, duplicate, invalid or stale facts remain
unknown. A returned status does not prove a healthy core; a responsive
backend does not prove authenticated app functions or isolation.

Optionally mount a **read-only, private** local discovery report from
`scripts/discover_applications.py` and set
`HOTPOT_APPLICATION_INVENTORY_FILE=/config/discovery.json` inside the
dashboard container. This is an explicitly configured file, not a request
parameter or upload endpoint. The dashboard reads only a regular, bounded
(256 KiB), non-symlink file, validates the schema and application/member
relationships, and projects only IDs, service identities/roles, running
states and a boolean indication of reported backend port publication.
The report has no observation timestamp, so its runtime claims are labeled
historical and protection stays unverified. Missing or invalid files produce
a fixed unavailable message with no path or parser details. Do not mount
raw Docker/Compose inspection, credentials or environment files; the original
manifest may contain private paths and binding data and is not exposed by
this view.

A reported backend publication is a reason for operator investigation, not
proof of an active ingress failure. No protection, live verification date,
Cloudflare route or actual firewall conclusion is synthesized from a health
response or an offline inventory. The remaining wizard, approved plan and
physical isolation verification are separate implementation/acceptance steps.
