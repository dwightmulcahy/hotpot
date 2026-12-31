# Operator-local hotpotctl foundation

Run from the checked-out repository with Python on a supported, verified
local filesystem. All commands default to stable JSON; prepend `--human`
for a short status summary. Exit 0 means success, 1 drift/unverified audit,
2 refused/invalid. No error includes the supplied contents. This is not
yet a runtime deployment manager.

```sh
python -m scripts.hotpotctl plan --root /private/config/current \
  --proposals /private/config/proposed --project example \
  --path compose.yaml --path registry.toml > reviewed-plan.json
python -m scripts.hotpotctl review --root /private/config/current < reviewed-plan.json
# Review the exact plan and intended root; approve the emitted digest manually.
python -m scripts.hotpotctl apply --root /private/config/current \
  --proposals /private/config/proposed --approved-digest APPROVED_DIGEST \
  --exclusive-maintenance < reviewed-plan.json
python -m scripts.hotpotctl verify --root /private/config/current < reviewed-plan.json
python -m scripts.hotpotctl review --root /private/config/current --action rollback < reviewed-plan.json
# Separately review and approve rollback.
python -m scripts.hotpotctl rollback --root /private/config/current \
  --approved-digest APPROVED_ROLLBACK_DIGEST --exclusive-maintenance < reviewed-plan.json
```

`plan`, `review`, and `verify` do not mutate a file. Select exact relative
configuration files in both explicit roots; missing originals are allowed,
not missing proposals. Paths and content hashes (not original/proposed bytes)
are in plans. Keep plans private. `apply` and `rollback` require exclusive
maintenance and explicit reviewed root/action approval. Never derive a
digest and automatically use it in a remote service. See
[durable transactions](durable-deployment.md) for filesystem requirements,
private backups, and manual recovery. Configuration verification is not
runtime verification; no Docker recreate or health-gated deployment is
performed by this CLI.

`audit < sanitized-audit.json` and `collect < projected-topology.json`
reuse offline P0 evidence evaluators. Their outputs distinguish observed
metadata from verified protection. `discover` refuses by default; only
`discover --authorize-local-docker-read` invokes the existing bounded,
read-only Docker inventory projection using the local socket. Never use it
on a machine the operator has not explicitly authorized. No raw env reads,
arbitrary shell commands, or Docker writes are added. Tests mock the
inventory adapter and operate on disposable configuration roots only.
