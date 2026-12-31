# Offline IPv4 static-address allocation

Prefer Docker service names on ordinary Compose networks when possible. Some
host-networked deployments need a stable backend address, but that address
must not conflict with a LAN route, another bridge, a gateway, a worker, an
existing container, or the Docker dynamic allocation pool.

`hotpot.network_allocation.plan_static_address` is an offline planning
primitive. It takes explicit inventory, not a Docker socket, scans or
filesystem paths. It does not change the bridge, generate firewall rules,
stop containers, query a host, or apply networking. The result is not an
address reservation; recollect complete evidence immediately before use.

Example with a synthetic, single-subnet bridge:

```python
from dataclasses import asdict
from hotpot.network_allocation import plan_static_address

plan = plan_static_address(
    driver="bridge",
    ipv6_enabled=False,
    subnets=["10.80.0.0/22"],
    gateway="10.80.0.1",
    dynamic_pool="10.80.0.0/24",
    assignments={
        "sample-web": "10.80.0.10",
        "sample-worker": "10.80.0.11",
    },
    other_networks=["192.0.2.0/24", "10.81.0.0/22"],
    reserved_addresses=["10.80.3.254"],
    target="sample-web",
)
assert plan.static_address == "10.80.3.253"
assert plan.unchanged_assignments == (("sample-worker", "10.80.0.11"),)
private_plan = asdict(plan)
```

Supply the actual existing network driver, IPv6 state, all IPAM subnet(s), one
explicitly configured dynamic pool, gateway, and **every** occupied or reserved
address (including stopped containers and configured static addresses).
The target must be uniquely identified in the assignments; for a new absent
target, set `new_target=True` explicitly. Include every relevant other Docker
bridge and LAN/routed network CIDR (exclude only the target bridge). Empty
lists are assertions of a complete inventory with no entries, not unknown
state.

The planner accepts only an IPv4-only bridge with one canonical subnet and a
proper, explicit dynamic pool. Missing/whole-subnet pool, overlap with other
networks, unsupported dual-stack/IPv6, duplicates, ambiguous identities,
invalid gateway, or exhaustion are refused. It never infers or changes
IPAM parameters. If the target already owns a usable address outside the
pool, that address is preserved; an explicit `preferred` can retain or
select an available outside-pool address. Otherwise it chooses the highest
free host address outside the pool, skipping the pool as an interval rather
than enumerating hosts. The gateway, auxiliary reservations and other
assignments are never repurposed. The result preserves worker assignment
evidence; it does not itself prove that worker traffic will still function.

No live address checks, Docker inspection or management permissions belong in
the proxy/dashboard. A later authorized host workflow must verify inventory
freshness, effective Compose/IPAM, bridge name, routing, firewall, worker
connectivity and absence of collisions before applying anything. This module
does not allocate a new network, support multiple pools, read host state, or
establish a physical QNAP acceptance result. Do not publish private topology
or plan contents.
