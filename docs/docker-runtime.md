# Narrow standard Linux runtime adapter

`scripts/docker_runtime.py` is an operator-local candidate implementation of
the injected runtime transaction. It is intentionally **not** a general
Compose deployment agent, QNAP plugin, public dashboard endpoint, or
automatic reconciler.

Supported operation only:

* Linux root maintenance, verified root-owned non-symlink Docker executable
  and Compose plugin at fixed standard Linux locations, root-owned local
  Unix socket at /run/docker.sock. QNAP markers and unsupported vendor
  executables refuse; no remote Docker context or arbitrary path.
* One explicitly selected existing private config root, one literal
  `compose.json` file, no interpolation, environment files, includes,
  overlays, builds, hooks, profiles or mutable image refs. Existing
  services only, exact affected set, unchanged same-image storage and
  security settings. Networks and named volumes must already be declared
  external; no bind mounts, host-network or wildcard/global listener
  configuration in this narrow profile.
* Exact installed Compose hash receipts for the complete project and
  affected before/after config identities. Rechecks unaffected service
  hashes, exact project/service/file/working-dir labels and immutable image
  identities, rejects replicas/ambiguity. A locally cached digest-pinned
  image must match the reviewed running image ID; no pull.
* Only fixed local read operations and one structured per-service Compose
  up command, `--detach --no-deps --no-build --pull never --force-recreate`.
  No down, delete, volume removal, shell, or free-form argv input.
* Bounded stdout, command execution and health polling. A healthy Docker
  receipt is not proof of LAN/public route or backend isolation; verify
  independently using the P0 audit workflow.

The owner must review both exact source models (including listener changes)
and the root-bound apply/rollback file plan, then construct a runtime plan
using actual Compose config hashes and running image IDs. This adapter's
Python entry point is `run_reviewed(root, runtime_plan, file_plan,
proposals, approved_digest=..., exclusive_maintenance=True)`. Do not
derive approval automatically inside a privileged service. The existing
file-only hotpotctl remains the default; no dashboard access to this
runtime function.

The private root-level journal stores no raw model/environment data. Its
immutable started/complete/failed records bind the reviewed runtime digest.
An unfinished record blocks all further runtime transactions in the root,
including new plans. After interruption, use independent local read-only
inspection and the retained file backup to establish exact state; do not
auto-resume. A new transaction requires explicit administrator reconciliation
of the marker and a freshly reviewed plan. Never remove the durable backup
to bypass approval. A failed recovery is manual, not a success.

All writers must honor exclusive maintenance (including Docker CLI and
the separate file-only CLI). The advisory runtime lock cannot prevent a
non-cooperating same-UID or root writer, daemon action or filesystem race.
Command timeout may mean Docker accepted a partial or complete request;
recovery uses observed state and refuses unknown results. This is not an
atomic cross-service operation.

Physical Linux/Docker applicability, actual Compose plugin invocation,
runtime health, and storage behavior remain operator acceptance. QNAP
mutation is deliberately gated. Tests use disposable private directories,
a fake Docker command runner and bounded harmless subprocess fixtures;
a parser-only Docker Compose config test runs where Docker is installed.
No live Docker daemon is accessed in the tests.
