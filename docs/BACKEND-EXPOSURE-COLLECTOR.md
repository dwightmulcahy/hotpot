# Offline topology evidence collector

The [audit evaluator](BACKEND-EXPOSURE-AUDIT.md) accepts explicit intended
policy, observations and probe receipts. This collector additionally derives
observations from **projected, already-sanitized** Compose and Docker
snapshots, flags disagreement between intended Compose and running topology,
and ties receipts to the complete capture. It never invokes Docker or Compose,
reads credential files, accesses the network, or runs a probe.

```sh
python3 scripts/collect_backend_exposure.py < projected-capture.json
```

Supply JSON schema 1 with these exact top-level fields:

- `schema`: integer 1.
- `capture_id`: new opaque identifier per collection, even when topology is
  unchanged. Capture all sources in a consistent, operator-controlled interval.
- `application`: `backend` and `proxy`, each an object with exact Compose
  `project` and `service` identifiers. They can be in different projects.
- `policy`: `intended` and `required_probes` as documented by the evaluator.
  Policy is approved independently, never automatically inferred from observed
  topology. Do not include secrets or environment values.
- `compose`: list of projected effective service records (after overlays and
  interpolation where appropriate; no unresolved or guessed network identities).
  Each record has `project`, `service`, `network_mode`, `networks`,
  `published`, `dependencies`.
- `runtime`: list of projected actual service records with the same first five
  fields plus `instance` (opaque immutable container identity, not image tag)
  and `running` (boolean), instead of `dependencies`.
- `networks`: projected network records with `id` and `ipv6` (boolean).
  Include each attached network, not just an intended Compose network.
- `observations`: independently inspected fields from the audit schema:
  `proxy_listeners`, `ingress_routes`, `trusted_proxy_cidrs`, `firewall_order`,
  `credential_refs`. Omit unknown fields. Include alternate origins, direct
  listeners, reverse proxies, firewall ordering and credential-scope findings.
  Never infer these facts from container health or intended Compose alone.
- `probes`: operator-supplied receipts; initially `{}`.

Example synthetic projected records (not the complete capture):

```json
{
  "compose": [
    {"project":"example","service":"web","network_mode":"bridge","networks":["appnet"],"published":[],"dependencies":[]},
    {"project":"example","service":"worker","network_mode":"bridge","networks":["appnet"],"published":[],"dependencies":[]},
    {"project":"edge","service":"proxy","network_mode":"host","networks":[],"published":[],"dependencies":[]}
  ],
  "runtime": [
    {"project":"example","service":"web","network_mode":"bridge","networks":["appnet"],"published":[],"instance":"web-container-1","running":true},
    {"project":"example","service":"worker","network_mode":"bridge","networks":["appnet"],"published":[],"instance":"worker-container-1","running":true},
    {"project":"edge","service":"proxy","network_mode":"host","networks":[],"published":[],"instance":"proxy-container-1","running":true}
  ],
  "networks": [{"id":"appnet","ipv6":false}]
}
```

Use stable opaque names for the actual resolved networks; preserve equality
across policy, Compose and runtime. Network modes are normalized to
`bridge` (including ordinary custom bridge networks), `host`, `none`,
`shared` (container/service network namespace sharing), or `unknown`.
Unsupported/ambiguous topology is not accepted as verified. Do not label an
unknown mode as ordinary bridge. Every effective published binding is an
object with literal IP `address` and integer `port`, including wildcard
binding and IPv6. Include every publication irrespective of transport; an
ambiguous/unresolved binding should stop projection rather than be omitted.
Dependencies are exact project/service pairs. Include cross-project dependencies
and services sharing the backend network, including unexpected runtime services.
Multiple replicas of a service or duplicate container identities are rejected
until represented unambiguously by a future schema.

No raw Docker inspect JSON, Compose YAML, environment dictionaries, labels,
credentials, file paths, tokens, arguments, or arbitrary metadata are accepted.
A caller should project only the documented fields at collection time; do not
dump raw inspect or effective Compose output into an intermediate report. Do not
place real topology or capture material in a public issue. This schema does not
authenticate a projection or guarantee completeness.

The report is redacted: audit check identifiers, states and a SHA-256 snapshot
digest, not the input topology or identifiers. After explicit approval and
actual independent checks of healthy backend/proxy, denied in-scope backend
paths, successful intended ingress and required dependency routes, add receipts
using the returned digest as the receipt's `snapshot`. Example receipt:

```json
{"backend_ipv4_denied":{"snapshot":"REPLACE_WITH_CURRENT_REPORT_DIGEST","passed":true}}
```

The digest includes policy, capture ID, projected records, container identities
and observations, but excludes receipts. Re-collection, changed topology,
recreation, or changed ordering invalidates earlier receipts. This is a
consistency link, not cryptographic attestation or proof of freshness; do not
reuse a capture ID or rely on a claimed test result from an untrusted party.
The collector never performs active tests. Missing evidence or a dependency
identified from Compose or runtime without complete matching topology cannot
qualify as verified. A dependency also requires a separate connectivity receipt.
Any known direct publication, backend host network, unapproved attachments,
IPv6 drift, mismatched effective Compose/runtime service, or frontend NAT
binding outside the independently observed listener set fails the audit.

Exit statuses follow the evaluator: 0 verified operator evidence, 1 incomplete
or failed, 2 invalid input. An independently verified, current production host
still requires explicit operator acceptance after actual approved tests.
