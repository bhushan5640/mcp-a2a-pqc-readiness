# Paired Java observation fields

Twenty rows represent two pinned runtime configurations at the same ten authorities. This is a purposive pilot with one bounded request per authority/configuration. It is not an ecosystem prevalence estimate.

| Field | Meaning |
| --- | --- |
| runtime | jdk25 or jdk27; exact configuration pins are in the reproduction config. |
| build | Vendor build, respectively 25.0.4.1+1 and 27+35 GA. |
| authority | Measured public hostname; excludes URL path and peer IP. |
| observed_date | UTC panel-start date; not a per-connection timestamp. |
| negotiated_group | Final non-HRR ServerHello key_share group on a valid certificate-verified connection; null means unestablished/unknown. |
| alpn | Observed application protocol negotiation; null means absent or unobserved. |
| verified_tls | Client certificate verification/completion result. It is distinct from protocol completion. |
| mcp_application | Always null: this is Java HTTP transport, with no official MCP SDK/application validation. |
| http_status | Transport response status, if received. HTTP 401 is authentication required and leaves protocol support unknown. |
| paired_peer_ip_equal | Whether the independently retained peer IPs match for the authority's two observed configurations; null if unobserved. No IP is exported. |
| paired_alpn_equal | Whether the pair's observed ALPN values match; null if unobserved. |

Literal null represents unavailable or unevaluated information. Default ClientHello offers are separate from completed negotiation. TLS 1.3 completion is observed and was not forced by the client; the default client can also offer TLS 1.2. HTTP transport outcomes do not establish OAuth, tools, tasks, authenticated readiness, or Bouncy Castle provider support. Matched peer IP/ALPN do not establish an identical origin or remove all temporal/configuration confounding. Configuration comparisons do not isolate a single causal runtime change.
