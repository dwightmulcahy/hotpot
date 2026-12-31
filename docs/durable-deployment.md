# Durable local configuration transaction

This is a file-only, Linux/POSIX candidate adapter for the offline transaction
plan in #123. It has no Docker, firewall, credentials service, or process
execution interface. No application is started or stopped. Keep the control
plane separate; never expose these functions as dashboard write endpoints.

Use the local adapter only during exclusive maintenance of an explicitly
selected, existing, normalized absolute configuration root. The root must be
owned by the executing account; no symlink ancestors, shared-writable root or
subdirectory, unsupported file types, shared-writable file, hardlink, extended
attribute/ACL, non-owned file, unexpected group or special permission bits.
Original files may be 0600, 0640 or 0644; their modes are preserved, and new
files use 0600. Linux filesystem support for directory descriptors, no-follow,
atomic replace, exclusive hardlink publication, flock and fsync is required.

Python operator integration (local plan/proposal bytes, not exported secrets):

```python
from scripts.durable_deployment import review, apply, rollback

digest = review(root, plan)
# Review the redacted plan and exact selected root before explicitly approving.
result = apply(root, plan, proposals, approved_digest=digest,
               exclusive_maintenance=True)
rollback_digest = review(root, plan, action="rollback")
# Separate explicit review/approval of rollback.
result = rollback(root, plan, approved_digest=rollback_digest,
                  exclusive_maintenance=True)
```

The approval digest binds the root directory device/inode, plan digest, and
action; it is not authentication. The local trusted operator must supply the
approved digest, not silently derive it inside a privileged remote service.
The preflight is read-only. Apply creates a private 0700 state directory and
uses a nonblocking workspace lock (stronger than one lock per project because
projects may share files). An immutable 0600 content-addressed backup record
is published without replacement and verified before the first file write.
The record contains original bytes and must never be exported or logged. A
single plan cannot overwrite its previous backup. File writes stage and fsync
in the destination directory, preserve permitted original modes, and use
atomic publication/replacement plus directory fsync and readback.

After a failed apply, rollback first checks every target, and restores only
objects matching original or approved new content/mode. Unexpected content
or rollback error requires manual recovery using the retained backup; the
adapter never reports success from unknown state. Interrupted operations
require explicit rollback review, not a scheduler. If interruption occurs
between exclusive hardlink publication and removing the temporary link, a
two-link object is deliberately rejected; inspect the private staging state
under exclusive maintenance before manual recovery.

This is not a filesystem-wide atomic transaction or an adversarial same-UID
compare-and-swap. Every authorized writer must honor the same maintenance
boundary and lock; concurrent non-cooperating same-user/root writers or
filesystem metadata races cannot be made safe by the advisory lock. Do not
use with active writers or unverified filesystems. Physical QNAP ACL and
fsync/locking behavior, real application health-gated migration and deploy
CLI wiring remain outstanding. Tests use only private disposable temporary
directories and injected failures.
