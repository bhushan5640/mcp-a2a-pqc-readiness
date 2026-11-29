# Full MCP census: 16-17 October 2026

This is the later declared-remote PulseMCP census used in the final talk. It is separate from the historical 251-authority mixed MCP/A2A dataset in the parent directory.

| Client offer | Eligible primary authorities | Verified | Hybrid | Classical | Nonverified |
| --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL reference defaults, version unrestricted | 4,739 | 4,309 | 3,221 | 1,088 | 430 |
| TLS 1.3, default groups | 4,739 | 4,233 | 3,219 | 1,014 | 506 |
| TLS 1.3, X25519MLKEM768 only | 4,739 | 3,216 | 3,216 | 0 | 1,523 |

The reference result is 74.8% hybrid among verified endpoints, or 68.0% among all eligible endpoints. Nonverified is not classical. All 4,309 observed reference-profile leaf public keys were classical. Six endpoints accepted hybrid-only yet selected X25519 under reference defaults; capability and selection are separate observations.

The registry traversal contained 21,597 records, including 6,172 declaring remote entries. The bounded frame included 6,429 HTTPS application URLs plus two HTTP URLs, 4,739 primary TLS authorities and 537 additional discovered TLS authorities. Three profiles across 5,276 authorities produced 15,828 prescribed cells. Endpoint means hostname and port, not URL path, operator or traffic volume.

Collection used OpenSSL 3.5.7, fresh handshakes, pinned public peers, certificate and hostname validation, and a frozen CA bundle. The reference profile did not force TLS 1.3. The 430 nonverified reference outcomes comprise 227 DNS unknowns, 112 transport/handshake unknowns, 34 timeouts, 30 certificate-verification failures and 27 explicit profile rejections.

## Authorization dependencies

Among 330 directed, deduplicated resource/issuer authority pairs with verified reference-profile handshakes on both sides, 39 selected classical at the resource and hybrid at the issuer; 12 had the reverse pattern. These 51 pairs are the 15.5% hybrid/classical contrast in the talk. The larger `any_group_difference` count includes other group differences and is not the same metric.

Exactly bound metadata relationships were observed separately from TLS, sometimes hours apart. The probed issuer identifier host is not necessarily the token endpoint. No OAuth flow, login or tool invocation was executed in the census. Of 1,493 exactly issuer-matched AS documents, 414 contained any nonempty value in the inspected signing fields and 1,079 did not. No ML-DSA label was observed in those fields; missing metadata is not evidence of inability.

## Files

- `summary.json`: allowlisted aggregate fields, including denominators, TLS profiles, certificate algorithms, authorization and HTTP coverage, and limitations.
- `tls-profiles.csv` and `tls-outcomes.csv`: profile totals and outcome categories.
- `authority-url-comparison.csv`: counts by authority versus URL projection. Multiple URL paths do not become independent handshakes.
- `registry-strata.csv`: overlapping registry descriptors, not measured traffic or endorsements.
- `resource-issuer-discordance.csv`: exact URL/issuer pairs versus directed authority-pair comparisons.
- `authorization-algorithm-advertisements.csv`: field-state and algorithm-label counts, not token inspection.
- `network-attribution-aggregates.json`: selected network-range match counts using the 20 October snapshot. Four edge-provider classes account for 2,068 of 3,221 reference-profile hybrid selections. Matches identify published networks, not hidden origins; unmatched peers are not proven origins.

CSV tables are unchanged reviewed outputs. Summary JSON files are restricted aggregate projections; raw bodies, IP addresses, path-level dependency tables and full collection archives are excluded. The offline verifier checks internal arithmetic and hashes, not the original handshakes.
