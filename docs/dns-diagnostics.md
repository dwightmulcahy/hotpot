# Scoped DNS and HTTPS diagnostic model (P2 foundation)

This module supplies bounded query construction, wire-response validation and diagnostic classification. It does not open sockets, make network calls, modify DNS records, change security filtering, install a scheduler, or automatically validate public routes. Operator-side transport adapters are separate. Tests use only synthetic DNS packets and mock callbacks.

`diagnose(hostname, approved_hosts, resolvers, run_dns, run_https=None)` requires an explicitly approved exact hostname (not a wildcard, IP address, URL or search domain). The caller is responsible for independently approved local operator configuration; never supply request-controlled hostnames or resolvers from a public request/UI. At most four explicitly supplied resolvers and two fixed A/AAAA questions per resolver are allowed; no probing neighboring names or ports. Resolver names and local/external roles are explicit. Standard DNS accepts an explicit unicast resolver IP; DoH accepts a credential-free HTTPS endpoint with conventional port/path `/dns-query`. Future adapters must use the configured endpoint only, bounded complete transaction deadline and response size (5 seconds, 65,535 bytes), authenticate DoH TLS and never follow redirects or silently substitute resolvers. The optional HTTPS callback receives one HEAD / on port 443 for the same approved hostname, TLS verification enabled and no redirects, credentials or query strings. Treat callback diagnostics as untrusted observations, not authorization.

The parser ties the response to the question and random transaction ID, rejects malformed/truncated/unsupported extended wire messages, validates bounded compressed names and relevant A/AAAA/CNAME chains, and classifies DNS outcomes:

- **answer**: relevant address records; unrelated records do not count.
- **nxdomain**: resolver reports NXDOMAIN; this does not prove all other resolvers agree.
- **nodata**: NOERROR with no relevant addresses and a matching authority SOA; a bare empty/incomplete answer is **indeterminate**.
- **servfail**, **dns-error**, **timeout**, **transport-error**, or **invalid-response** are separate outcomes.
- Returned `negative_ttl` is only the lower of applicable SOA TTL and MINIMUM in the observed response. It is potential negative-cache lifetime evidence, not proof of an active cache, freshness or authoritative correctness. No DNSSEC validation is claimed.

Resolver comparison compares address sets and comparable positive/negative outcomes for the same record type, not TTL differences. Cross-role divergence is labeled **possible** split DNS, not proof; CDN geo steering, resolver policy and stale data can also cause differences. Standard vs DoH is a configured transport distinction; no resolver replacement or disabling filtering is automatic. The DoH callback must independently verify TLS, HTTP status and media type before supplying DNS payload.

HTTPS classification distinguishes verified TLS HTTP response, auth/policy challenge (401/403), redirect not followed, timeout, transport/TLS errors or invalid/unverified response. A 401 does not establish valid signed-in access, direct backend isolation, or correct Cloudflare origin routing. Every result states `route_verified: false`. Transport adapters, live resolver/TLS and route evidence, and Cloudflare scoped API operations are tracked separately under #98.

Run `python -m unittest discover -s tests -p test_dns_diagnostics.py -v`. No real external network calls occur in these tests.
