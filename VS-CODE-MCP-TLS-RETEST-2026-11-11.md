# VS Code remote MCP TLS retest · 11 November 2026

We tested VS Code **1.146.0** with bundled **GitHub Copilot Chat 0.74.0** on **macOS 27.2 (arm64)**. The test used the default Copilot harness in the local VS Code editor and its native remote HTTPS MCP tool path.

| TLS 1.3 server policy | Completed MCP calls | Observed failure |
|---|---:|---|
| Classical only (X25519) | 0/3 | TLS protocol-version rejection |
| Mixed (X25519MLKEM768 preferred, X25519 fallback) | 0/3 | TLS protocol-version rejection |
| Hybrid only (X25519MLKEM768) | 0/3 | TLS protocol-version rejection |

The TLS 1.3 fixture returned a protocol-version alert before ServerHello, certificate validation or MCP tool discovery. In a separate diagnostic, the same Copilot path completed one MCP tool call over TLS 1.2 with P-256 and certificate validation enabled.

On **16 October 2026**, the tested **VS Code 1.124.2 / Copilot Chat 0.52.0** configuration completed 3/3 classical-only and 3/3 mixed-policy calls over X25519. It omitted X25519MLKEM768 in 24 observed ClientHellos and completed 0/3 hybrid-only calls. The October mixed policy allowed both groups. The November mixed policy explicitly preferred hybrid.

## Test method

1. Run an owned Streamable HTTP MCP fixture at one HTTPS hostname with a publicly trusted certificate. Keep the hostname and certificate fixed across policies. Configure an OpenSSL 3.5.5 TLS terminator for TLS 1.3 only. Disable session tickets, session caching and early data.
2. Apply the three key exchange policies in the table. In the mixed policy, place X25519MLKEM768 in a higher-preference group tuple so a client that supports hybrid can receive a HelloRetryRequest for its key share.
3. Verify certificate and hostname validation with a hybrid-capable OpenSSL 3.6.2 control client. Verify X25519 in classical-only mode and X25519MLKEM768 in mixed and hybrid-only modes. Confirm that a validating MCP reference client completes an exact nonce round trip under each policy.
4. Use an isolated VS Code profile and register the fixture as a remote HTTP MCP server in the test workspace. Keep the default Copilot harness and certificate validation enabled. In three fresh Copilot sessions per policy, request one call to a read-only tool that echoes a unique trial nonce. Confirm a fresh, non-resumed connection for each trial.
5. Record the ClientHello groups and key shares, any HelloRetryRequest or alert, the negotiated protocol and group, and the MCP outcome. Count a call as complete when the tool returns the expected nonce and server logs link the operation to its TLS connection. When TLS fails before MCP starts, correlate the fresh connection with the session's initialization window and report the failure stage.
6. After the TLS 1.3 trials, run the separate TLS 1.2 diagnostic with the same hostname and certificate, P-256, and a new nonce.

These observations describe the measured VS Code builds, Copilot harnesses and server policies. The fixture used a classical ECDSA certificate. The hybrid group under test concerns TLS key establishment.

[VS Code 1.146 release notes](https://code.visualstudio.com/updates/v1_146) · [OpenSSL 3.5 group selection and HelloRetryRequest](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
