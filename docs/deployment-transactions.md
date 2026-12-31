# Offline configuration deployment transaction foundation

`scripts/deployment_transaction.py` is a pure planning and rehearsal
foundation. The only mutation-capable adapter is an explicitly disposable
in-memory file map. It cannot execute Docker, shell commands, firewall changes,
or host writes. Do not use it as a production deployment tool.

- `make_plan(project, originals, proposals)` accepts bounded maps of relative
  YAML/TOML/JSON paths to original bytes (or null for a missing file) and
  proposed bytes. It rejects deletion, traversal, absolute paths, hidden/env
  files, executable scripts, unsupported types and oversized plans.
- The schema-1 plan contains only project, sorted changed paths, their expected
  SHA-256 hashes (null original means a planned creation), and canonical
  digest. It never embeds original/proposed contents. Treat file paths and
  their hashes as local infrastructure metadata, not public telemetry.
- `execute(workspace, plan, changed_proposals)` is rehearsal by default:
  validate plan and proposed content hashes, compare all current inputs, and
  report rehearsal success without mutation or backup allocation. Pass only
  proposal bytes for paths listed in the plan.
- `execute(..., apply=True, approved_digest=plan["plan_digest"])` explicitly
  exercises apply on the disposable memory adapter. A per-project nonblocking
  lock guards the operation. Save a frozen, no-overwrite original backup
  record before replacement, then compare-and-replace files. If an operation
  fails, rollback to originals only when affected contents still match the
  intended hashes. Retain the backup record if recovery is unsafe.
- `rollback(workspace, plan, approved_digest=...)` verifies the immutable
  in-memory backup identity, original content hashes and all current file
  states before restoring. It preserves unrelated files; a file initially
  absent may be removed only while it still matches the planned created
  content. A conflicting later change refuses rollback.
- `read_config(root, relative_path)` is a separate **read-only** helper for
  explicit operator-authorized local configuration roots. It opens each
  ancestor by directory descriptor without following symlinks and refuses
  regular files with multiple links, unexpected owner, group/other write
  permissions, file mutation during read, excessive bytes, or unavailable
  safe-open support. Missing final file returns null, missing ancestor fails.
  It does not resolve arbitrary links, inspect environments, or expose file
  contents in plan output.

Illustrative offline use:

```python
from scripts.deployment_transaction import MemoryWorkspace, make_plan, execute, rollback

old = {"demo/compose.yml": b"services: {}\n"}
new = {"demo/compose.yml": b"name: demo\nservices: {}\n"}
plan = make_plan("demo", old, new)
workspace = MemoryWorkspace(old)
execute(workspace, plan, new)  # rehearsal; no writes
execute(workspace, plan, new, apply=True, approved_digest=plan["plan_digest"])
rollback(workspace, plan, approved_digest=plan["plan_digest"])
```

This establishes the explicit plan/review/approval/stale-check/backup/restore
contract, not real host transaction durability. Before any actual host-side
apply is implemented, require root/device identity bound to the approval,
durable private no-overwrite backups with mode/ownership preservation and
integrity receipts, process-wide interproject conflict checks and project
locks, atomic same-filesystem staging with directory fsync, robust interruption
recovery, and independent effective Compose/health/rollback gates. The
memory adapter's frozen record cannot survive process death; it deliberately
does not pretend to be a crash-safe host backup. No app data or volume
deletion, live deployment, or arbitrary shell execution is supported.
