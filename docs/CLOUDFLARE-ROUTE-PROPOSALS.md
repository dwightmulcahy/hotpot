# Cloudflare route and DNS proposal foundation

This P2 increment provides a read-only **injected** Cloudflare API transport
contract and an offline reviewable route/DNS proposal. It has no default
network transport, CLI, provider write methods, token-file lookup, automatic
reconciliation, or production deployment. The management plane must eventually
supply an explicitly authorized TLS-only fixed-host, no-redirect, bounded
read adapter; the current tests use mock responses only.

The implementation uses Cloudflare's official API descriptions:
- [List tunnels](https://developers.cloudflare.com/api/tunnels/methods/list/)
- [Read remote tunnel configuration](https://developers.cloudflare.com/api/tunnels/config/methods/get/)
- [List DNS records](https://developers.cloudflare.com/api/dns/records/methods/list/)
- [Published application DNS routing](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/dns/)

A future authorized transport should receive a separate least-privilege
read token, scoped to the intended account and selected DNS zone, with only
the permissions required to read zone metadata, tunnel configuration and
DNS records. Do not use a global API key, an existing broad WAF-management
token, a tunnel connector token, or a provider edit token for these reads.
The caller provides the read token privately in memory; it is never put
into projected inventories, proposals or diagnostics.

    from scripts.cloudflare_route_plan import ReadClient, plan_route

    client = ReadClient(scoped_read_token, authorized_get_transport)
    result = plan_route(client, explicit_specification)
    report = result.redacted_summary

The injected transport signature is (method, absolute_url, headers) -> bytes.
The client constructs only GET requests to the fixed api.cloudflare.com
API base and the list-zones/list-tunnels/get-configuration/list-DNS endpoints.
No token endpoint or write method is supported. Input IDs and hostname
filters are strict; paginated reads have bounded page size/count and reject
incomplete, ambiguous, excessive or unsupported metadata. The transport
itself must enforce TLS certificate validation, no redirect, request deadline
and response byte limits; no live transport is provided in this increment.

The explicit planning specification includes:
- public_ingress="approved-planning" and a named nonsecret authorization_ref.
- exact account_id, zone_name, zone_id, tunnel_id and canonical hostname;
  only an explicit subdomain of the selected active zone is supported.
- trusted_proxy_origin and backend_origin: distinct exact endpoints,
  canonical HTTP(S) private literal IP or single service label with explicit
  port, no credentials/path/query/fragments/implicit defaults.
- origin_scope="separate-trusted-proxy" and origin_snapshot: current reviewed
  projected topology digest. This records independently established intended
  origin scope, not proof of actual routing or permission to publish.

The planner checks selected account/zone identity and remotely managed tunnel,
ordered ingress rules and final 404 catch-all, exact hostname and DNS records.
It can propose inserting an exact route immediately before the catch-all,
retargeting an unambiguous exact route, or creating a proxied CNAME to the
selected tunnel. Existing matching route/DNS is retained. Wildcard or
catch-all shadowing, path specificity, duplicate routes, explicit blocking
rules, unsupported origin, custom global/matching route policy, wrong or
multiple DNS records, and direct A/AAAA/other records require manual review.
No alternate provider policy, WAF rule, access policy, wildcard or existing
conflicting DNS record is modified.

Unrelated origin credentials, arbitrary origin configuration, full provider
error text, DNS TXT/other record content and tunnel connector/connection
details are not retained. Private target metadata and a projection digest
support human review; redacted summary exposes only fixed result categories,
tunnel status, action types and digest, with write_authorized=false. This
digest covers the sanitized projection, not all provider configuration and not
a write authorization or atomic freshness guarantee.

A proposal is neither a deployed public hostname nor verified protection.
A future scoped write workflow must re-read full relevant state with
appropriate permissions, preserve all unrelated origin/security settings,
validate a separately approved exact change and rollback snapshot, and
verify actual healthy trusted-proxy routing/denial of backend bypass.
DNS resolution, TLS reachability and firewall/source-vantage checks remain
separate work. Tests are synthetic mock-only; no actual Cloudflare account,
token, DNS query or public endpoint is accessed.
