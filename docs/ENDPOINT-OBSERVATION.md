# One explicitly authorized endpoint observation

This host-side helper is optional. It does not grant the dashboard or public
proxy network-testing or Docker privileges. It never accepts address ranges,
lists, runtime discovery targets, proxy settings, redirect locations, command
arguments, credentials, or arbitrary HTTP methods. This is not a protection
verdict or automatic audit receipt generator.

Create one private JSON plan with the following fields (synthetic example;
timestamps must be set to the current UTC Unix seconds before review):

    {
      "schema": 1,
      "authorization_ref": "operator-reviewed-change",
      "endpoint_ref": "example-local-proxy",
      "snapshot": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "address": "127.0.0.1",
      "port": 8121,
      "protocol": "http-head",
      "host": "example.test",
      "path": "/health",
      "issued_at": 1000,
      "expires_at": 1060
    }

The opaque authorization and endpoint references identify the operator-approved
test; do not include secrets. The snapshot is the SHA-256 digest from the
current independently collected [topology evidence](BACKEND-EXPOSURE-COLLECTOR.md).
Set issued_at and expires_at to a currently valid interval no longer than
ten minutes.

Review the full plan locally, including the actual destination literal IP
address and port, protocol, HTTP Host / TLS server name, exact path and
authorized source vantage. First run without authorization:

    python3 scripts/observe_endpoint.py < endpoint-plan.json

It prints the canonical plan digest and authorization-required without opening
any socket. After conscious approval of the exact private plan and its source
vantage, supply that digest:

    python3 scripts/observe_endpoint.py --authorize-endpoint-sha256 APPROVED_DIGEST < endpoint-plan.json

A missing, changed, or expired plan does not connect. This is an operator
attestation and consistency binding, not a signed authorization service.
Do not automatically copy the digest into a second command, replay approved
plans from other operators, or run this on infrastructure you do not administer.

Protocols:
- tcp: host and path must be null. Attempt a single TCP connection.
- http-head: supply explicit DNS-style Host and safe literal path (no query,
  fragment or escaping). Connect to the exact approved IP, send only HEAD,
  no authentication headers, and read only a bounded HTTP status line.
- https-head: same as http-head, but verify TLS against the explicit approved
  server name with the system trust store. No insecure TLS option.

The explicit HTTP host name is used only in the Host header and TLS SNI/
certificate check, never resolved to another address. No redirects are followed.
Unspecified, multicast, link-local, IPv4-mapped IPv6 and unsupported reserved
addresses are rejected. The operation uses one literal address and port and a
maximum three-second deadline, bounded by the approval window. The report
contains the plan digest, original snapshot digest, fixed observation category,
and optional numeric HTTP status, not private addresses, authorization names,
headers, redirect URLs, or server responses.

A TCP connection or HTTP status is not proof of application health or
protection. Timeout, connection refused or unavailable does not establish
firewall enforcement; the backend or route may be down. A 3xx response is
not followed and does not prove the intended route. TLS failures are not
bypassed. Exit 0 means an observation was recorded (including negative or
inconclusive observations), not successful access or verified blocking;
exit 2 means incomplete approval or invalid input.

Use only explicitly approved endpoints from the intended vantage, independently
confirm backend and proxy health, validate expected positive routes, then assess
each intended denial and worker route with actual host/firewall evidence. Only
the operator may translate sufficient observations to the audit evaluator's
snapshot-bound receipts. Tests use synthetic mocks and an ephemeral loopback
HTTP fixture; no production tests, host changes, or broad network discovery
are performed.
