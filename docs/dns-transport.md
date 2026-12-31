# Explicit operator DNS diagnostic CLI

`python -m hotpot.dns_transport --confirm-authorized` is a local read-only command. It reads one bounded JSON configuration on stdin; the flag is the local operator's explicit confirmation that the exact target and resolver endpoints are authorized. The approved hostname list is independently operator-supplied. Do not expose this CLI as a public request-controlled endpoint or use it to scan unrelated infrastructure. No configuration, DNS record, Cloudflare route or security setting is modified.

Synthetic example (documentation-only addresses and names; do not attempt to contact them):

```json
{
  "hostname": "service.example.test",
  "approved_hosts": ["service.example.test"],
  "resolvers": [
    {"name":"lan","transport":"dns","endpoint":"192.0.2.53","role":"local","address":null},
    {"name":"secure","transport":"doh","endpoint":"https://dns.example.test/dns-query","role":"external","address":"192.0.2.54"}
  ],
  "https_address": "192.0.2.55"
}
```

Use only independently verified, explicitly approved numeric resolver addresses. The standard DNS adapter sends two fixed queries, A and AAAA, over TCP to port 53 for each configured ordinary resolver. It does not use UDP fallback, the system resolver, search domains, alternate endpoints, proxy settings or additional addresses. A resolver that does not support TCP produces a transport outcome, not an instruction to change the resolver or disable filtering. At most four resolvers are allowed.

DoH uses its separately provided numeric IP, the exact configured HTTPS hostname as SNI/Host, the platform CA trust store, mandatory certificate/hostname verification, TLS 1.2+, HTTP/1.1 POST to `/dns-query` and DNS-message media type. No DNS lookup of the endpoint hostname, redirects, cookies, authentication or resolver substitution is performed. If the explicitly provided address is stale, update the operator configuration only after independent verification rather than expanding the scan. Status other than 200, unexpected media type, ambiguous framing, compression, unsupported HTTP trailers and truncated/oversized bodies are refused. Standard content length, bounded chunked bodies and close-delimited bodies are supported. Some HTTP/2-only or unusual endpoints are intentionally unsupported.

The optional direct HTTPS check uses a separately operator-approved numeric target IP with the exact authorized hostname as SNI/Host, mandatory TLS verification and one HEAD / at 443, no redirects or credential use. Set `https_address` to null to omit it. This is **not** a reproduction of a browser's resolver-selected path or proof of Cloudflare origin routing. A 401/403 is only an authentication/policy response. Private projections should not become public to test them.

Each network operation uses one five-second monotonic deadline through connection, TLS handshake, request/response framing and body reads, with bounded response and header sizes. A full four-resolver check has at most eight five-second queries and one optional five-second HTTPS check. Input is bounded to 64 KiB. The result omits exact target, addresses, endpoints, HTTP headers and secrets; it reports named resolver labels, per-record-type outcome/address count, observed negative TTL and divergence/possible split DNS, and HTTPS classification. `route_verified` remains false. Use non-sensitive resolver labels. Exit 0 indicates diagnostics completed (individual timeout/error results may still exist), exit 1 indicates invalid scope/configuration or refusal.

Tests use synthetic mocked sockets/TLS and a local in-process socketpair for real stream framing; no external calls, real TLS connection or configuration changes occur in CI. Actual operator endpoint authorization, real resolver/TLS reachability, and Cloudflare routing/security verification remain separate.
