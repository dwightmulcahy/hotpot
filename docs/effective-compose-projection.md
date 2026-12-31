# Safe effective Compose projection

Use `python -m scripts.project_effective_compose < sanitized-effective-model.json`
to convert a deliberately minimized Compose-shaped fixture/export into the
`compose` list understood by the [discovery projection](application-discovery.md).
It does not run Docker or open Compose/env/secret files. It is not a raw
`docker compose config --format json` ingester: that command can expose expanded
environment values and credentials, and must not be piped into this program.

The input root is exactly `{"schema":1,"projects":[...]}`. For each project,
supply `project`, `working_dir` (normalized absolute path or null),
`compose_files` (ordered normalized absolute YAML paths), and `config`.
The sanitized effective configuration permits only `name`, `services` (map
of actual Compose service names), and `volumes` (optional map of named volume
declarations). A service may include:

- `image`: declared image reference, including an optional digest pin. This
  is not the runtime image ID; verify actual immutable image identity
  independently before planning or applying a change.
- `labels`: only the exact keys `io.hotpot.managed` ("true"/"false"),
  `io.hotpot.role` (core, backend, worker, dependency, dashboard), and
  `io.hotpot.instance-id` (stable lowercase ID). Omit unknown roles; never
  infer them from naming, container image or open ports.
- `depends_on`: normalized mapping of service names to tables containing
  optional `condition` (service_started, service_healthy,
  service_completed_successfully), `required` boolean, `restart` boolean.
- `ports`: list of **minimized** long-syntax records with integer `target`
  and optional `protocol` (tcp, udp, sctp); do not retain host publishing
  data here. It comes separately from the topology collector.
- `expose`: list of port strings (e.g. "8080/tcp" or "8080").
- `healthcheck`: minimized `{"present":true,"disable":false}` table,
  or omitted/null. Never retain actual health commands or arguments.
- `volumes`: list with `type` (volume, bind, tmpfs); `source` only for
  a named volume reference, omitted for anonymous volumes and other types.
  Never supply bind sources, mount targets, driver options, or actual data.
  Named volume declarations may contain `name` and boolean `external` only.

Example (synthetic):

```json
{
  "schema": 1,
  "projects": [{
    "project": "demo",
    "working_dir": "/example/config",
    "compose_files": ["/example/config/base.yml", "/example/config/resources.yml"],
    "config": {
      "name": "demo",
      "services": {
        "gateway": {
          "image": "example/gateway:1",
          "labels": {
            "io.hotpot.managed": "true",
            "io.hotpot.role": "core",
            "io.hotpot.instance-id": "demo"
          },
          "ports": [{"target": 8080, "protocol": "tcp"}]
        },
        "web": {
          "image": "example/app:1",
          "labels": {
            "io.hotpot.role": "backend",
            "io.hotpot.instance-id": "demo"
          },
          "expose": ["8080/tcp"],
          "volumes": [{"type": "volume", "source": "data"}]
        }
      },
      "volumes": {"data": {}}
    }
  }]
}
```

The output object is `{"schema":1,"compose":[...]}`; combine only its
`compose` list with the explicitly authorized topology collector's
schema-1 output under the discovery input's `topology` key. Validate both at
the discovery entrypoint. Declared dependencies without corresponding model
services and absent/ambiguous role mappings remain unresolved in discovery;
a projection never proves backend protection or deployment readiness.

An unsupported field, duplicate key/project, invalid reference, excessive
input or non-minimized metadata is rejected with a fixed error. Prepare
the minimized model locally from an explicitly approved configuration or
fixture, keeping actual files and expanded values outside this interface.
This adapter does not yet invoke the Compose parser or capture its effective
configuration automatically. Actual running image IDs, bridge/subnet/gateway
data and approved host path resolution still require independent local
evidence. The original approved Compose files, not this projection, are the
source of truth for any future reviewed configuration change.
