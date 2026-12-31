# Operator-managed restart assessment (QNAP acceptance foundation)

Hotpot does not install a boot script, scheduler, service hook, or automatic firewall reconciliation. QNAP Container Station startup is not evidence that Docker has recreated its forwarding chain or bridge interfaces. A previously approved review cannot be replayed silently after reboot: local configuration may change and the QNAP mutation adapter remains deliberately refused.

## Durable desired policy

Keep the original immutable root-local saved review record and its independently approved **apply** digest in protected persistent operator storage. That record contains the exact desired rules and approved prior policy; the digest binds the reviewed intent, not operator authentication or live applicability. It may be assessed on a separate trusted Linux administrative workstation if the NAS lacks a supported Python environment. Keep the saved record, digest, observations and any private network data off public repositories and chat transcripts. Do not re-create a new approval merely to make observed drift appear accepted.

Use `python -m hotpot.firewall_restart --state-dir PRIVATE_RECORD_DIRECTORY --approved-original-digest APPROVED_DIGEST RECORD_ID` with a bounded JSON array of one to six locally captured observations on stdin. Each object has the keys `version`, `snapshot`, and `bridges`: the actual selected family's version text, complete `iptables-save -c -t filter` output including counters, and the names of observed bridge interfaces from an independent inspection. A null entry indicates a temporarily unavailable capture. A synthetic observation can be constructed with a fixture filter table and fictional interface names. Never invent live evidence. The replay command reads no host firewall and performs no writes, sleeps, or network probes. The library's optional injected read-only polling function allows at most six attempts with 0–5 second delay and requires the caller to bound each capture; no polling daemon is provided.

The result distinguishes:

- **waiting-readiness** internally: no capture, Docker chain or worker bridge missing, or no forwarding hook yet; bounded replay/polling converts exhausted readiness to **unverifiable**.
- **unverifiable**: unsupported/mismatched backend, incomplete state or readiness timeout. Do not repair.
- **drift**: chain/hook order, unexpected managed references, missing desired rules, or changed managed rules. Only a completely absent conflict-free managed scope can be a *candidate* for fresh review, never an approval or repair. Changed prestate is marked stale; even an unchanged prestate requires new independent operator review after a restart.
- **configuration-matched**: exact compiled managed rules, known hook ordering and expected named worker bridge evidence match the supplied observation. This is configuration evidence, not physical protection. No topology membership, bridge filtering behavior, network reachability, or firewall persistence guarantee is inferred.

Every result states `automatic_apply: false`. The command returns zero only for configuration match, 1 for invalid review/input, and 2 for drift/unverifiable. QNAP compatibility and actual restart behavior remain operator acceptance, not inferred from a synthetic fixture.

## Read-only physical acceptance checklist for separately approved maintenance

Do not restart a host/service while clients depend on it. Arrange a recoverable maintenance window and physical or out-of-band console. Capture protected local evidence before restart, after **Container Station-only** restart, and separately after **host reboot**, once application readiness is established. Never run these checks on infrastructure without explicit operator authorization. Commands below are read-only and use no actual deployment addresses. Invoke only the trusted installed tooling; if a command is absent or unsupported, stop and report the limitation, not a substitute firewall implementation.

```sh
uname -srm
command -v iptables iptables-save ip6tables ip6tables-save ip docker
iptables --version
iptables -S FORWARD
iptables -S DOCKER-USER
iptables -L DOCKER-USER -n -v
iptables-save -c -t filter
ip6tables --version
ip6tables-save -c -t filter
ip -d link show type bridge
docker ps --format '{{.Names}} {{.Status}} {{.Ports}}'
docker network inspect --format '{{.Name}} {{.Driver}} {{.EnableIPv6}} {{json .IPAM.Config}} {{range .Containers}}{{println .Name .IPv4Address .IPv6Address}}{{end}}' "$PROJECT_NETWORK"
```

Use a known, operator-approved individual project network identifier in PROJECT_NETWORK. Avoid full container inspection, raw environment variables, credentials and unrelated applications. Keep raw output private; summarize only required status/metrics publicly. Verify that expected bridge identifiers actually exist, are bridges, have only approved participants, and that firewall rules still traverse in intended order. A bridge name in the assessment alone cannot prove these facts. Verify that namespace/bridge filtering settings and interface availability are compatible with the intended policy. If IPv6 is intentionally disabled, establish that independently; absence of one output is not proof of disabled IPv6.

From an explicitly approved LAN client and other controlled test source, check intended proxy health, signed-in app paths if applicable, direct backend isolation, intended worker communication, and public trusted ingress separately using the operator's existing endpoints and credentials. Correlate the direct isolation test with a relevant DROP counter increase, not simply an HTTP status. Preserve active workload and local/private routes. Never expose a private projection path publicly to test it.

If boot or service restart leaves chains absent or conflicting, preserve evidence and halt. Do not apply the original digest or install a startup script. Only a future physically validated QNAP-specific adapter, verified persistence mechanism, independently reviewed fresh plan and separately approved operation may change host firewall state. Physical boot readiness, Container Station restart order, actual rule acceptance, persistent directory/ACL behavior and active reachability are tracked by #92.
