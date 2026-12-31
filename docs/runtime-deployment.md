# Injected health-gated transaction model

This is a same-image, existing-service **offline orchestration contract**, not
a Docker adapter. It never invokes a command, stops a real container, or
changes a volume. The caller constructs a bounded ordered list of explicitly
affected service names, exact before/after image identities and effective
configuration SHA256 values, and binds that list to the previously reviewed
file plan and separate root-specific apply and rollback digests. Image
changes, unchanged entries, duplicates, and missing storage compatibility
approval are refused. Select only services whose restarts are compatible
with existing storage; no cross-version data migration is attempted.

`rehearsal(runtime, plan, file_plan)` checks only the before identities and
health. `execute(runtime, files, plan, file_plan, approved_digest=...,
exclusive_maintenance=True)` expects trusted injected adapters, not
untrusted JSON objects. The runtime adapter must provide a root-wide
exclusive maintenance lock, a bounded exact snapshot for the supplied
project and names, a structured single-service recreation method pinned to
the approved image identity and an explicit health receipt within a bound.
The files adapter must connect to the durable file transaction layer and
supply a positive verified result for separate apply and rollback approvals.
This code provides **no production implementation** of these adapters.

The orchestrator snapshots before staging, before and after each targeted
recreation, and after all health gates. An unhealthy or stale state refuses
progress. On failure, recovery is limited to identities exactly matching
either before or after for each approved service, restores file state using
the separately approved rollback digest, and restores changed runtime
services in reverse order. Unknown state, failed rollback, or uncertain
file stage requires manual recovery. There is no generic shell, project
discovery, volume deletion, or arbitrary Docker argv boundary.

A future real adapter must independently prove maintenance exclusivity,
current effective Compose/file/image identities, bounded actual Docker
health and local isolation evidence, and durable interruption recovery
before enabling it. The present tests inject only in-memory synthetic
state, including health failures and stale/unknown state. No live Docker,
QNAP or public service is contacted.
