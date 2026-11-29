# Historical baseline data dictionary

Evidence cut: 15-16 October 2026. These cohorts are separate from the later full MCP census and Agent Card frame.


`data/authority-tls-observations.csv` contains one row per authority in the 251-authority default TLS 1.3 frame:

| Column | Meaning |
| --- | --- |
| `authority` | Measured DNS authority, without IP address or URL path. |
| `measured_at_utc` | UTC timestamp of the default-profile observation. |
| `selection_strata` | Semicolon-separated cohort roles; strata overlap. |
| `requested_profile` | Configured profile offered by the client. |
| `tls_version` | Negotiated TLS version, or `unknown` when no version was recorded. |
| `selected_group_class` | `hybrid`, `classical`, or `unknown`; fine-grained names are omitted where the source parser did not preserve them reliably. |
| `certificate_authorized` | `true` for a completed verified handshake; `unknown` when no verified handshake was recorded. |
| `outcome` | Verified handshake, transport/handshake unknown, or DNS/address-policy unknown. |
| `observation_count` | Source result records represented by the row; one per row. A DNS/address-policy unknown can correspond to zero TLS handshakes. |

`data/client-runtime-observations.csv` contains 30 rows (ten authorities across three Node.js configurations). Its columns are `authority`, `measured_at_utc`, `client`, `client_version`, `tls_version`, `selected_group`, `certificate_authorized`, `application_outcome`, and `observation_count`.

`data/signature-policy-lab-reference.csv` contains the 11 owned fixture cases and their SDK/local policy acceptance results. Its columns are the case name, the three SDK allowlist outcomes, and the local any-valid, PQ-required, and both-required policy outcomes. Keys and raw signatures are not included.

`data/oauth-metadata-summary.csv` contains reviewed aggregate counts from one deterministic resource URL per selected authority. Its columns are `metric`, `count`, `denominator`, and `interpretation`. `data/oauth-cross-authority-tls-pairs.csv` contains the reviewed paired group comparison for binding-checked cross-authority issuer chains, with counts for chain pairs, distinct resources, and distinct downstream authorities. Neither file contains resource URLs, issuer URLs, response bodies, paths, tokens, or per-provider rows. Missing algorithm metadata is unknown; the absence of an observed ML-DSA label is not evidence of absent support or use. Tier B candidate chains remain unresolved and are excluded from the paired comparison. The method follows the [MCP authorization specification](https://modelcontextprotocol.io/specification/draft/basic/authorization).

`data/runtime-matrix-v2-observations.csv` contains 69 curated runtime rows: 50 actual MCP SDK requests, nine Python A2A CardResolver requests, and ten Java TLS transport rows. Its columns record protocol, SDK and version, OS image, language runtime, TLS library, mode, measured authority, panel start time, negotiated key-exchange group and class, HTTP status, application result, and measurement role. Among actual MCP SDK rows, 40 HTTP 401 outcomes mean authentication required and protocol support unknown. Java rows record transport only and have no application assessment. See `data/RUNTIME-DATASET-NOTES.md` for the exact cohort definitions and interpretation limits.

`data/private-pki-client-matrix.csv` contains 20 reviewed observations across five client configurations and four synthetic certificate profiles. It records whether TLS and the application request completed, the fixed X25519 key exchange, and any failure stage. Certificates, private keys, raw handshakes, and tool logs are excluded.
