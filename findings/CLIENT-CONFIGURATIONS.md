# Client configurations and runtime comparisons

## Installed and hosted clients: 16 October 2026

The server policies were C (X25519 only), M (X25519MLKEM768 and X25519), and H (X25519MLKEM768 only). Cells count completed nonce-joined MCP tool calls out of three selected trials, with the negotiated group attributed to the carrying TLS connection.

| Tested configuration | C | M | H |
| --- | --- | --- | --- |
| Claude Code CLI 2.1.301 | 3/3, X25519 | 3/3, hybrid | 3/3, hybrid in the separate extended run |
| App-bundled Codex CLI 0.163.0-alpha.10.2, invoked separately | 3/3, X25519 | 3/3, hybrid | 3/3, hybrid |
| ChatGPT web custom connector, hosted build not exposed | 3/3, X25519 | 3/3, hybrid | 3/3, hybrid |
| IntelliJ IDEA 2026.2.3 / Copilot 1.19.0 | 3/3, X25519 | 3/3, hybrid | 3/3, hybrid |
| Claude Desktop 2.42304.0 / mcp-remote 0.15.1 / external Node 22.21.1 | 3/3, X25519 | 3/3, hybrid | 3/3, hybrid |
| VS Code 1.124.2 / Copilot Chat 0.52.0 | 3/3, X25519 | 3/3, X25519 | 0/3, TLS failures |

Hybrid means X25519MLKEM768. All certificate authentication in these tests was classical. Five of six configurations completed hybrid tool calls under the tested mixed and hybrid-only treatments; this is a configuration panel, not product prevalence or a guarantee about current versions.

### Method and preserved limits

CLI trials used a scoped private ECDSA root, loopback fixture, OpenSSL 3.6.2 terminator and MCP 2.3.0 backend. The primary bound was 60 seconds or five accepted TCP connections. Claude's original H trials completed 1/3 calls despite completed hybrid handshakes; the separate ten-connection extension completed 3/3. Both sets remain distinct. The full CLI ledger contains 38 trials, 115 server-accepted connections, 51 completed handshakes and 19 nonce-joined completions, including setup, negative controls and extensions. Those totals are not the denominator for the selected table.

Wrong-hostname and untrusted-root controls failed for both CLIs. Claude exposed specific verifier errors; Codex's retained client output was generic, so its exact verifier reason remains unobserved. Early Codex native executable pre-trial hashes were not recorded. No independent packet capture was taken for these product tests.

Hosted and public IDE trials used an owned HTTPS fixture behind TCP/SNI pass-through, an OpenSSL 3.5.5 terminator and one publicly trusted ECDSA certificate. Calls were joined by exact nonce, backend socket, time and request ordinal, with UI corroboration. Fresh server handshakes do not prove fresh hosted or IDE processes; those processes were reused. ChatGPT's exact values were visible in the UI, but its raw client tool payload was not independently captured.

Claude Desktop measures the external bridge's HTTPS connection, not native Desktop or Claude cloud TLS. Claude cloud connector controls were unavailable and no cloud TLS trial was submitted. Separate setup failures, retries, ChatGPT's post-success cap and unattributed connections are not hidden inside a universal success claim.

October VS Code H trials retained 12 key-share failures across 15 connections and no MCP request. All 24 observed ClientHellos omitted group 4588. UI cancellation alone is not a TLS diagnosis. The [11 November retest](../VS-CODE-MCP-TLS-RETEST-2026-11-11.md) is separate: its exact newer configuration failed TLS 1.3 version negotiation in all three policies and completed a separate TLS 1.2 diagnostic.

## Runtime and policy bundles

The historical [runtime matrix](../data/runtime-matrix-v2-observations.csv), [Node panel](../data/client-runtime-observations.csv) and [paired Java observations](../data/java-v3-paired-observations.csv) retain their original cohorts and definitions. HTTP 401 leaves application support unknown. Java rows are transport measurements, not official Java MCP SDK sessions.

In the final talk, Python MCP on Ubuntu 22.04/OpenSSL 3.0.2 and Ubuntu 24.04/OpenSSL 3.0.13 selected zero hybrid groups in the ten-authority panel, while Debian 13/OpenSSL 3.5.7 selected six. Node 22.14 selected zero; Node 22.23 and 24.22 selected six. The tested Temurin 25.0.4.1+1 selected zero; Temurin JDK 27 selected six. These compare deployed bundles, not isolated causal library changes.

The separately reviewed 20 October ARM64 Docker panel used Python 3.12, native OpenSSL 3.5.8 and MCP 2.3.0. UBI 10.1 DEFAULT selected hybrid at 6/10; Amazon Linux 2023.12 selected 0/10 under DEFAULT and 6/10 under DEFAULT:PQ. There was one handshake per endpoint; three Cloudflare names are correlated. UBI capture decoding used a disclosed host-side TShark bridge. The UBI 9 row failed its planned OpenSSL 3.0 control criterion and is excluded from the comparison.

The Ubuntu 26.04/Python 3.14/OpenSSL 3.5.5 row shown in the final PDF is a later 6/10 observation, not a row silently added to the older baseline CSV. Raw evidence for these later runtime additions is outside this curated export.

## Certificate chains and signature policy

The [private-PKI matrix](../data/private-pki-client-matrix.csv) and [owned reproduction lab](../reproducibility/private-pki-lab/README.md) separate fixed X25519 key establishment from certificate authentication. Five exact configurations tested four chain profiles. Three accepted the mixed EC-root / ML-DSA-issuer / EC-leaf profile; two failed at different stages. This is owned synthetic PKI, not public WebPKI or a performance study.

The [signature-policy reference matrix](../data/signature-policy-lab-reference.csv) compares a2a-sdk 1.2.2 / PyJWT 2.13.0 with local policies. The tested SDK accepts any valid supported signature, while its backend does not verify ML-DSA. A local require-PQ policy explicitly implements and requires ML-DSA. Require-both is a different local policy. This is policy behavior, not by itself a vulnerability claim.
