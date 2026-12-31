# Private local onboarding artifact generation

The dashboard **Applications → Plan onboarding** wizard downloads a
redacted nonexecutable review. It intentionally does not accept raw Compose,
environment files, credentials, private paths, or effective models.

Use the following local workflow only after reviewing the intended LAN-only
scope. The generator consumes the exact schema-1 wizard review and refuses
registered IDs, unresolved/ambiguous backends, existing/multiple cores,
unsupported discovered roles, cross-project members, public/mixed/tunnel
profiles, changed identity or host port, and unapproved scope changes.

## 1. Prepare private local input

Inside an operator-controlled owner-only directory (0700), save the downloaded
review JSON, a private copy of the original Compose source, and the exact
explicit specification mapping described in
[COMPOSE-SCAFFOLD.md](COMPOSE-SCAFFOLD.md). Do not modify live files to prepare
these copies. Inputs must be owner-only regular files (0600, no symlinks).
The specification contains explicit image digest, existing project/backend
and worker identities, scoped LAN CIDRs, health gate and host path
references, not credential values. For QNAP, also prepare the actual
[STATIC-ADDRESS-ALLOCATION.md](STATIC-ADDRESS-ALLOCATION.md) result and
explicit existing bridge interface name, as described in
[COMPOSE-QNAP-SCAFFOLD.md](COMPOSE-QNAP-SCAFFOLD.md).

## 2. Generate **draft**, private configuration artifacts

From the checked-out Hotpot repository:

```sh
umask 077
WORK=/private/operator-work
python -m scripts.generate_onboarding_artifacts draft \
  --review "$WORK/review.json" --source "$WORK/original.compose.yaml" \
  --specification "$WORK/specification.json" --output "$WORK/private-draft"
```

Use absolute input paths if your private work directory is different from
the repository. The output parent must be owner-only and already exist;
the output directory must not exist. For a QNAP LAN review, include
`--allocation "$WORK/allocation.json" --bridge-name br-example`. Standard Compose
does not accept those arguments.

The new directory is mode 0700; fixed files are mode 0600. It contains the
actual `candidate.compose.yaml`, `standalone.registry.toml`, a fixed redacted
`review-report.json`, and (standard bridge only) `staged.compose.yaml`.
The candidate and staged source preserve original private configuration;
they may contain existing sensitive values. Keep all of them local and
do not upload them to the dashboard or a public issue. The manifest is
standalone for this application; **never replace a live multi-app registry
with it**. No overwrite or automatic cleanup is performed; a failed partial
draft has no completion report. The outputs are unvalidated drafts, not
deployment files approved for apply.

## 3. Parse and independently verify the effective models

Use the installed target Compose parser's **config-only** operation, not
`up`, `run` or `down`, to produce normalized JSON for the original,
candidate and (standard bridge only) staged draft. Keep these JSON files
private and **outside** the draft output directory. Use the original
project name, project directory, exact interpolation context and all
ordered resource/override files consistently for each parse. For example,
adapt the following operator-local command for each of the three inputs:

```sh
docker compose --project-name example --project-directory "$PROJECT_DIR" \
  --env-file "$ENV_FILE" -f "$SOURCE" -f "$OVERLAY" config --format json > "$MODEL"
```

Omit absent overrides/env-file flags; never guess source paths. First verify
the parser invocation itself is supported by the target platform. Effective
JSON may expose interpolated values; keep it mode 0600 and private.

Then validate the unchanged draft files and supplied effective models:

```sh
python -m scripts.generate_onboarding_artifacts validate \
  --review "$WORK/review.json" --source "$WORK/original.compose.yaml" \
  --specification "$WORK/specification.json" --draft-dir "$WORK/private-draft" \
  --before-model "$WORK/before.json" --staged-model "$WORK/staged.json" \
  --candidate-model "$WORK/candidate.json" > "$WORK/validation-receipt.json"
```

For QNAP, omit `--staged-model` and supply the same allocation and bridge
arguments from draft generation. The validator regenerates the draft from
the exact private inputs, compares the complete output file set and bytes,
and runs the selected generator's strict effective-model equality and
security checks against your supplied normalized models. It does not run
Compose itself or prove the parser provenance, network routing, physical
host protection or runtime health. Review the redacted receipt. Changes
to the review/source/spec/allocation or output bytes invalidate validation;
generate a new draft. Both modes emit fixed JSON statuses and never print
private file paths, contents or parser diagnostics to stdout.

## 4. Prepare the separate operator plan

Only after independently reviewing effective models, scope, file and
credential permissions, unchanged workers, backup/rollback, actual target
parser compatibility, firewall and host prerequisites, prepare a **private
proposed root** containing the exact approved candidate and independently
merged existing registry changes. Do not copy a standalone registry over
an existing registry. Use the operator-local [hotpotctl plan](hotpotctl.md)
workflow once available, with exact relative file paths in the two explicit
roots, and review its digest separately. The onboarding review, draft
receipt and effective-model receipt are **not** approval to stage or apply.
No runtime changes, Compose recreation, firewall changes, public access,
or automatic apply are implemented by this CLI.
