# Runtime matrix reproduction

This package contains the reviewed stable runtime-matrix source. Original client and wire-observer logic is preserved; packaging changes are limited to package-relative paths and dispatch safety. `cohort.json` contains only ten reviewed MCP URLs and three previously observed A2A card URLs. It includes no registry locators or collection-plan notes.

The runner executes owned localhost fixtures by default. Public endpoint requests require explicit manual dispatch with `--public`; the bootstrap wrapper requires `RUNTIME_PUBLIC=1`. Public dispatch is bounded to the bundled cohort, performs one request per configured URL without retries or redirects, rejects nonpublic DNS results, and stops on failed owned gates or invalid capture. Actual DNS and address checks determine eligibility.

From a disposable Debian or Ubuntu runner, install the system prerequisites and run the bootstrap as root. It downloads pinned dependencies and OpenSSL 3.5.7 source, verifies its published SHA-256, and builds owned controls. The default command sends no cohort requests:

```sh
sudo env MATRIX_ROW=python-ubuntu22 ./reproducibility/runtime-matrix-v2/bootstrap.sh
```

Public requests require a separate explicit setting:

```sh
sudo env MATRIX_ROW=python-ubuntu22 RUNTIME_PUBLIC=1 ./reproducibility/runtime-matrix-v2/bootstrap.sh
```

`MATRIX_ROW` selects a reviewed runtime configuration: `python-ubuntu22`, `python-ubuntu24`, `python-debian13`, `go-default`, `go-fips-on`, `go-fips-only`, or `jdk`. The `go-fips-only` row is owned-fixture-only. Bootstrap and system package installation require network access; the runner contacts the configured public cohort only when explicit dispatch is enabled.

Raw run output can contain addresses, packet captures, diagnostics, run identifiers, and authority-level details. Keep local `artifacts/` private and out of source control. The public CSV is a separately reviewed, sanitized derivative; it contains no packet captures, full request logs, or IP addresses.

Package validation compiled the clients, passed the observer regression tests and shell syntax check, and ran all eight owned controls for both Python MCP and A2A clients in the Debian 13 package layout. Required controls passed. The optional `p256-hybrid` support control was not supported in that environment and is not a required gate. The complete reviewed runtime study included 69 public connections and 80 owned control decodes; all raw captures remain private.
