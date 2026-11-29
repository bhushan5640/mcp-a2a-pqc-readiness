# Owned private-PKI client lab

This lab tests synthetic root → intermediate → leaf chains on `localhost`. It performs TLS 1.3 server authentication with X25519 fixed as key exchange, separating certificate authentication from post-quantum key establishment. The profiles vary the leaf SPKI and issuer signature: classical, ML-DSA-65 leaf, ML-DSA-65 issuer, and all ML-DSA-65. Fresh keys and certificates are created in a temporary directory for each client row and deleted after the run.

The curated results are in `../../data/private-pki-client-matrix.csv`. Five exact client configurations were evaluated. Node 24.22.0 HTTPS transport, Python 3.13.5/OpenSSL 3.5.7/MCP 2.3.0, and Go 1.27.2/MCP SDK 1.8.0 accepted all four profiles. Python 3.10.12/OpenSSL 3.0.2 and Temurin 25.0.4.1/SunJSSE 25 accepted the classical control but did not complete the three ML-DSA profiles. Across 15 ML-DSA positive attempts, nine succeeded and six failed: five at TLS signature negotiation and one at issuer-key certificate validation. These are exact client configurations, not a causal isolation of the OpenSSL version. The older Python configuration reached ECDSA TLS CertificateVerify with the mixed chain, then failed because its certificate validator lacked the ML-DSA issuer public key.

The lab sends requests only to owned loopback fixtures. Run it from a disposable Debian or Ubuntu environment with `MATRIX_ROW` set to a reviewed client configuration:

```sh
sudo env MATRIX_ROW=python-debian13-openssl35 ./reproducibility/private-pki-lab/bootstrap.sh
```

The bootstrap uses pinned Python or Go dependencies and requires OpenSSL 3.5.7 with ML-DSA support. It reuses `/opt/fixture-openssl/bin/openssl` when available; otherwise it builds official OpenSSL 3.5.7 source using the pinned SHA-256 in `build_openssl.sh`. For direct use, inspect `runner.py --help`, then validate the new output directory with `validate_output.py`.

Local output may contain certificates, detailed errors, traces, and toolchain provenance. Keep generated `artifacts/` private and out of source control. This public package includes only the curated CSV and reproduction code, never run artifacts or certificates. The validator checks the classical gate, required hostname/untrusted/expiry controls, ephemeral key deletion, and private-key markers.

Certificate bodies and handshake bytes are descriptive, not performance measurements. Mixed chains change structure as well as an algorithm field. Trusting a root does not establish verification of its self-signature. The fixed X25519 channels are not fully post-quantum. Browser reference results, public-Web-PKI availability, deployment prevalence, performance, and production readiness are outside this lab.
