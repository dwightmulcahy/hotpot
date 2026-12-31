# Offline onboarding review wizard

Open the authenticated **Applications** view and choose **Plan onboarding**.
The wizard can select an application ID from the optional sanitized discovery
report or accept a new explicit manual project/backend identity. An existing
registered or discovered identity cannot be overwritten by a manual entry.
The current discovery evidence is read again before each review and download.

Select the existing LAN port and explicitly confirm preserving its address
and port (including bookmarks). The supported initial review profiles are
standard Compose LAN and QNAP LAN. Public/tunnel-only/mixed ingress, automatic
publication, actual host address allocation and any apply function are not
available; those require independently reviewed future topology/generator
integration.

The review distinguishes declared identity from imported snapshot state and
lists unresolved operator checks. It never infers that a port is free or
that a healthy backend proves protection. It emits a redacted, versioned JSON
`hotpot-onboarding-review` with `deployment.executable=false`,
`compose_generated=false`, and `apply=false`. No raw infrastructure paths,
bindings, credentials, public route decisions, application data or session
tokens are included. A digest detects changes in the review inputs or
projected evidence between preview and download; it is not an execution
signature or approval. A stale or invalid review must be regenerated.

The GET wizard and POST review/download endpoints use existing dashboard
authorization, signed session cookies, CSRF verification and bounded strict
form parsing. No file upload, Docker socket, network operation, host command,
server-side plan persistence or apply endpoint is introduced. The browser
downloads the review locally on request.

Before any future generator or deployment workflow uses the review, the
operator must provide the original private effective Compose model and
independently verify current host/worker/backup/firewall facts, selected LAN
address and port, compatible planner/generator schemas, and exact
reviewed rollback/health/verification criteria. Do not treat this artifact
as a deployment manifest or physical QNAP acceptance.

For the next operator-local step, follow [ONBOARDING-ARTIFACTS.md](ONBOARDING-ARTIFACTS.md). The dashboard review remains redacted; actual draft YAML and registry files are generated privately on the operator computer and validated separately.
