# Host firewall policy model (P0 foundation)

The host-side `hotpot.firewall_policy` module compiles exact IPv4/IPv6 TCP backend and listener policies into canonical iptables filter-table rule tuples. It performs no subprocess execution and cannot mutate a host. This is a building block for later explicit, transactional installation, not a deployable firewall manager.

- Use one Policy per concrete backend/listener address family. Wildcard bindings, IPv6 link-local/scoped addresses, and mapped IPv6 addresses are rejected. An empty policy never counts as matched.
- The backend chain matches only the specified destination and TCP port, preserving same-bridge worker traffic using RETURN rather than ACCEPT. The worker bridge must be dedicated to that application's approved services; shared or unexpected peers must be rejected by later topology verification.
- The listener chain limits the specified destination and TCP port to loopback-origin traffic or explicit LAN interface/CIDR matches. RETURN never overrides existing operator firewall decisions. The model does not cover a distinct loopback-bound listener, NAT before/after INPUT, published alternate ports, host OUTPUT, or non-TCP ingress.
- A normalized snapshot must show unconditional first-position hooks in FORWARD, DOCKER-USER and INPUT, and an exact managed chain. Mere match is configuration evidence, not proof of protection. Missing supported-family evidence or native nftables returns unverifiable. Native nftables and unknown firewall layouts must not be modified based on this model.
- Counters, topology, actual active verification, persistence following Container Station/Docker restarts, native nftables support, stale-plan checks, and transactional apply/rollback remain separate acceptance work under #92. No live service, firewall, or restart testing is performed by these unit tests.

Tests use synthetic addresses only. Run `python -m unittest discover -s tests -p test_firewall_policy.py -v`. No firewall privileges are necessary.
