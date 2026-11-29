# Paired Java transport reproduction

Scope: two pinned Eclipse Adoptium/SunJSSE configurations, Java 25.0.4.1+1-LTS and Java 27+35 GA, using the same Java HTTP transport and bounded MCP-shaped server/discover request. This is transport only: no official Java MCP SDK, completed MCP session, OAuth, tools, tasks or authenticated readiness is tested. Configuration comparisons do not isolate a single causal JDK change.

On a disposable Debian/Ubuntu Linux measurement machine with packet-capture privileges, run from the package directory:

```sh
bash reproducibility/java-v3/bootstrap.sh
```

This installs build/capture prerequisites and downloads the JDK/OpenSSL archives, verifying the exact SHA-256 pins in config.json and bootstrap.sh. It runs owned loopback fixtures only by default. Installation requires network; the measurement fixtures are owned. Do not use an intercepting proxy as the endpoint measurement vantage. Capture tools and distribution package versions are recorded, not fully locked.

Only an operator authorized to contact the frozen ten-authority cohort should manually opt into the 20-request public panel with JAVA_V3_PUBLIC=1. Both runtimes must pass the owned calibration first; the runtime runner repeats its owned gates before each public panel. Public captures require a direct network path and reject proxy environment variables. No retries, redirects or authentication are requested. Generated artifacts can contain IPs, paths and raw captures; review them separately and do not add them to this curated export.

The runner distinguishes successful certificate-verified transport and final non-HRR ServerHello key_share from offered algorithms. It verifies absence of a ServerHello PSK selection on successful connections. Default ClientHello offers can include TLS 1.2 and TLS 1.3; observed TLS 1.3 completion does not mean TLS 1.3 was client-forced. Default advertised groups are not evidence of successful hybrid negotiation. HTTP 401 leaves application protocol support unknown. Source expectations, owned controls and public paired results remain separate evidence layers.

SOURCE-PROVENANCE.json records original and packaged hashes and every packaging adaptation. The common Java transport bytes are unchanged from the preserved V2 source.
