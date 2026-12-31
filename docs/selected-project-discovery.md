# Explicit selected-project local discovery

The host-side entrypoint reads only explicitly named Compose projects:

```sh
python -m scripts.collect_project_discovery \
  --project demo --project demo-proxy \
  --authorize-local-docker-read
```

Without the authorization flag it performs no read. This is a bounded,
local Docker-socket-only metadata operation, not deployment. It lists
running and stopped containers by the exact Compose project label and
uses fixed Docker Go-template projections (no raw inspect output). It
enumerates bounded local network metadata to resolve the selected
containers' network references; only attached networks are emitted.
It rejects ambiguous replicas and changing inventory rather than
guessing.

The result includes observed immutable Docker image IDs and configured
image references separately; a tag or declared pin is not runtime image
identity. It also includes configured exposure/published binding facts,
network membership and reported IPv4/IPv6 addresses (not inferred static
allocation), healthcheck presence and observed status, named mount
references only, and specifically allowlisted Compose/Hotpot role,
instance and management labels. Compose project working directory and
ordered configuration-file label references are normalized and retained
as path metadata only; the command never reads those referenced files.
It does not emit arbitrary labels, container environment, healthcheck
commands, bind mount sources, secret material, or raw inspect data.
The manifest itself contains local topology metadata and should remain
private.

Missing or conflicting effective configuration, Compose paths, roles or
dependencies remain `needs-input`, not inferred from container names.
The optional effective configuration projection is explicit:

```sh
python -m scripts.collect_project_discovery \
  --project demo --project demo-proxy \
  --authorize-local-docker-read --with-model < sanitized-effective-model.json
```

Use the strictly minimized input schema in
[Safe effective Compose projection](effective-compose-projection.md).
Declaring model projects outside the named selection is rejected before
Docker inspection. The selected project metadata and declared model are
kept distinct; conflicting Compose references or explicit role labels
are flagged. The discovery state is always unverified, regardless of
container status.

The command intentionally does not invoke `docker compose config` on
arbitrary local Compose files. Compose versions and features such as
env files, interpolation, include and extends may read or expose
credential values and unrelated files. Prepare minimized model material
separately with explicit approval and retain actual Compose files only
inside the operator's approved local configuration boundary. This
collection is not proof of effective port-removal semantics, real
network subnet/gateway allocation or cross-project dependency
resolution.

The port collision output is conservative and scoped to the selected
projects only. Unknown or unselected projects, non-Docker listeners,
full network allocation and real isolation remain explicit deployment
preflight work. No app creation, Docker lifecycle action, data mutation,
or firewall change occurs. The current tests use synthetic mocked
Docker responses, not a live host or NAS.
