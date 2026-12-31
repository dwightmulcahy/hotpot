# Constrained source port-transfer foundation

This planning-only foundation moves an existing explicit backend host TCP
publication to an already configured Hotpot bridge-network proxy in the
same Compose project. It is not an onboarding wizard, automatic address
allocator, QNAP host-network migration or apply workflow.

On synthetic or independently sanitized offline fixtures:

    from scripts.compose_port_transfer import generate, validate_effective

    plan = generate(source_text, "app", "edge", 8080, 18081)
    # plan.candidate is the private candidate YAML, not an apply-ready file.
    # plan.redacted_summary reports only structural change counts.
    report = validate_effective(plan, before_effective_model, after_effective_model)

The source must contain a single conventional block-style services mapping,
distinct target service mappings with no target-service anchor, direct
backend ports block and no explicit proxy ports. This increment accepts
quoted short TCP port forms with explicit specific literal host IP,
published host port and exact backend target, with optional /tcp. Bracketed
IPv6 is supported. It retains the host IP and published port, changing only
the container target. Dynamic, wildcard, unresolved, implicit-address,
range, UDP, long/flow/alias port declarations or ambiguous duplicate
publications fail closed. The proxy must be already configured with the
approved target port and backend service-name upstream, non-loopback
container bind, explicit managed/core/instance-id labels, a shared
non-external bridge network, and unambiguous single active replica.
Unsupported YAML must be handled by an explicitly reviewed future parser.

All unrelated text is preserved (including extension anchors/merge usage
outside the edited block, env_file references, comments, worker dependencies,
security configuration, resource settings and unchanged overlays). The
explicit port block is cut from the backend and moved to the proxy, not
appended in an override. A port-block comment moves with its binding.
The generator does not read referenced files, resolve interpolation,
parse YAML with an unsafe loader, read secrets, call Docker or modify any
file. Keep candidate source private: it still contains the original
unrelated text and is not itself a redacted artifact.

Before accepting a candidate, parse the exact before and after effective
Compose models with the **same** project identity, Compose implementation,
complete ordered overlays and interpolation context, in an isolated
synthetic or appropriately sanitized offline rehearsal. Never feed live
secret-bearing effective configs to this helper or print/export them in
reports. Use only the narrow required evidence locally. The validator
requires exactly the intended backend bindings originally present, zero
effective backend publications afterward, and identical host bindings on
the approved proxy target. Any remaining backend publication (including
through overlay append semantics), unexpected proxy binding, potential
same TCP port conflict, network/proxy config ambiguity, or unrelated
effective model difference fails closed. The comparison operates in memory;
only fixed diagnostic codes and structural counts are returned.

CI runs the actual Docker Compose parser on hard-coded synthetic inputs
with worker dependency, resource overlay, extension anchor and env-file
fixture, and rejects both an append-only override and a conflicting overlay
that reintroduces backend publication. No production configuration, external
files, credentials, running daemon, containers or network access are used.

Effective-model validation alone is not a deployment approval. Host process
port conflicts, existing external networks, firewall persistence, health,
actual route identity, target-host Compose compatibility and rollback
need separate checks. Additional management steps are tracked separately:
multi-file source rewriting, automatic IP allocation, privileged transactions,
wizard integration and QNAP-specific handling. No apply operation is exposed.
