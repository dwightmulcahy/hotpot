# New LAN proxy activation review

The #121 generator has a deliberate separation between generated artifacts,
effective-model validation and operator deployment. The guarded existing-service
Linux runtime adapter cannot safely launch its new proxy: #121 emits a YAML
scaffold with scoped credential/registry/data bind references and may retain
existing environment-file references/overlays. The runtime adapter supports
one literal JSON file and existing services only. This increment does not
widen that privilege and does not attempt production Docker operations.

## Offline CLI

```sh
python -m scripts.proxy_activation plan < private-activation-bundle.json
python -m scripts.proxy_activation verify < private-post-activation-receipts.json
python -m scripts.proxy_activation review-journal < private-interruption-receipts.json
```

These commands operate only on explicit supplied artifacts. Exit 2 refuses
invalid input, exit 0 verifies supplied structure/identity, never actual
host acceptance. No contents are logged on error. The plan includes hashes,
service/container IDs and the explicit reviewed LAN endpoint; keep artifacts
private. A plan digest does not authenticate a user.

The bundle contains the exact original `source`, explicit #121 `spec`,
and `models` (original, staged, candidate normalized Compose outputs from
the same installed parser, ordered overlays and context). Include complete
`before` project observations keyed by service, each with immutable Docker
container `id`, running `image` ID, Compose `config` hash, boolean
`healthy`, and canonical `bindings` arrays `[address, publishedPort,
targetPort]`. Only one existing backend bookmark can be transferred, and
the candidate must leave no backend published ports.

Provide `original_hashes` and `candidate_hashes` from the same effective
parser, with exactly the original and candidate service scopes; unchanged
workers' hashes must remain identical. Supply locally verified digest-pinned
Hotpot `proxy_image` ID, and exact SHA256 receipt references
`firewall_receipt` and `mount_receipt` from separately reviewed firewall,
image, scope/credential/file/ACL and host checks. These references do not
prove the checks happened. Bind the separate root-local file apply and
rollback approvals as `file_apply_digest` and `file_rollback_digest`.
The exact generated candidate, registry, original source and normalized
models are hashed on each invocation, never reconstructed from an untrusted
arbitrary Compose command.

For `verify`, supply `{"bundle": {...}, "observed": {...}, "proxy_id":
"64 lower-case hex characters"}`. This requires the exact new service,
new backend container, no backend publication, exact proxy binding, same
running backend image, expected effective hashes and unchanged workers.
It cannot establish physical source restrictions or isolation.

For `review-journal`, supply `{"bundle": {...}, "entries": [...]}`.
Each append-only supplied receipt has exact `activation_digest`, `phase`
and nullable `proxy_id`. Completion must match the proxy-created ID.
The reviewer detects incomplete/invalid/rollback/manual sequences and never
resumes automatically. The injected adapters must durably record each intent
before mutation and prevent duplicate transactions; that persistent production
implementation remains outstanding. Do not treat a fabricated receipt as
operator evidence.

## Manual activation acceptance; no automatic production adapter

1. Keep the existing backend and all workers running while taking verified
   native backups. Preserve exact local running image IDs, Compose hashes,
   configuration, registry, mounts and existing bookmarks. Confirm all
   original services healthy.
2. Review the actual installed Compose parser's effective original/staged/
   candidate outputs and all ordered overlays. Resolve the registry and
   scoped credential/data paths separately. Verify private ownership, ACLs,
   exact read-only/writable mount policy, no links, and no unexpected bind
   access. Confirm the exact immutable proxy image is already local.
3. Independently approve the required local firewall policy, no public
   routes, private LAN source checks, port conflict check, separate root
   file apply/rollback approvals and exact activation digest. QNAP
   Container Station and restart persistence require physical operator
   acceptance. Do not weaken or bypass a fail-closed gate.
4. In exclusive maintenance, stage only the reviewed files using a verified
   local backup/transaction workflow. Recreate only the approved backend,
   preserving volumes and worker topology. Verify expected immutable image,
   effective config, active health and actual denial of the old direct
   backend port before launching the proxy. Never publish a second direct
   backend route.
5. Only after that positive denial and prelaunch evidence, create the one
   approved proxy using its exact reviewed local image, bind scope and
   transferred bookmark. Record its exact new container ID. Confirm
   health, unchanged workers, correct LAN ingress, backend isolation and
   failed public/unauthorized ingress with independent authorized probes.
   Never call a healthy proxy proof of protection.
6. On partial failure, inspect exact identities and private journal first.
   If a new proxy exists but its creation receipt/ID is unknown, do not
   automatically remove anything. Otherwise remove only the specifically
   recorded new proxy container after verifying project/service/image/config
   and binding identity; never delete any volumes, data directories, worker
   or unrelated container. Restore only exact reviewed configuration from
   the verified backup and restore the prior backend configuration/health.
   Unexpected state, failed rollback or interrupted journal requires manual
   reconciliation rather than retries or automatic resume.

The `execute` function exercises the same order using trusted **injected
mock-only** runtime, file and durable-journal contracts. These adapters are
not accepted from JSON, no command strings or subprocess API are supplied,
and the CLI exposes no apply operation. Tests reuse the actual #121
generator and strict effective-model validator; the existing #121 CI parser
fixture verifies real Compose parser behavior. New tests exercise exact
candidate binding, positive denial before launch, scoped removal when the
creation ID is known, worker preservation and manual recovery when identity,
rollback or journal is uncertain. No live host, Docker, Cloudflare or
firewall operations are performed.
