# Offline application discovery projection

`python -m scripts.discover_applications < projected-discovery.json` generates a
versioned read-only JSON inventory. It never executes Docker or reads Compose,
environment, secret or mount files. The output is **not proof of protection**.

The input has exactly three top-level fields:

- `schema`: integer 1.
- `topology`: the successful schema-1 projection produced by
  `scripts/collect_docker_topology.py` (runtime container identities, project and
  service labels, running state, actual/configured host binding facts, network
  attachment names and IPv6 flags). Obtain this only with explicit local
  operator approval; the offline command works with a previously exported
  fixture. Do not pass raw Docker inspect results.
- `compose`: list of explicitly allowlisted effective model projections, one
  per project. A project has `project`, `working_dir` (absolute normalized
  path or null), `compose_files` (ordered absolute YAML paths, including
  resource/override files) and `services` (list, possibly empty).
  Each service has precisely the following fields:

  | Field | Meaning |
  | --- | --- |
  | `service` | Compose service name, not assumed from naming conventions |
  | `role` | core, backend, worker, dependency, dashboard, or null |
  | `app_id` | Explicit stable lowercase application ID or null |
  | `managed` | boolean; projected `io.hotpot.managed` |
  | `depends_on` | List of service names in the same project |
  | `image` | Declared Docker image reference or null |
  | `container_ports` | List of declared/exposed container ports as strings like `8080/tcp` |
  | `healthcheck` | boolean: presence, never the command |
  | `volume_refs` | List of named volume references, never file contents |

The Compose projection must be supplied by a trusted local operator or a
purpose-built allowlisted projection adapter. Extract known `io.hotpot.role`,
`io.hotpot.instance-id` and Compose project/service metadata only. For roles
not explicitly known, use null rather than guessing from names, image tags,
published ports or health status. Do not feed raw `docker compose config`
output, arbitrary labels, credentials, healthcheck commands, bind mount source
paths, environment values or env-file contents into this interface. The
current runtime capture does not include actual image identities, container
target-port mapping, network IP/gateway/subnet data or Compose file references.
Those are deliberately not invented from declaration data. Capturing them
requires a separate safe projection adapter.

The inventory groups multiple services and cross-project application members
by explicit IDs and retains declared and observed facts separately. Project
state `needs-input` means unresolved identity, file reference, dependency,
or runtime evidence; `unmanaged` means no Compose labels. Application status
`candidate` only means a uniquely declared backend and core with no unresolved
project mapping. It is never a deployment decision or health/security result.
Potential host-port overlaps are conservative because the existing topology
projection flattens protocol and includes configured bindings for stopped
containers; verify actual bindings before applying anything. Runtime and
network identity conflicts, unknown fields, duplicate keys or excessive
inputs fail closed with a minimal fixed diagnostic.

Next-stage planning must consume the original operator-approved configuration
and independently verify the effective Compose model, paths, image identities,
network allocation and isolation; the discovery manifest alone is not
sufficient to deploy. Treat the manifest as local infrastructure metadata;
do not publish or expose host details through unauthenticated endpoints.
