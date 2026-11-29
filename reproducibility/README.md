# Reproduction guide

Run all commands below from the repository root. Historical baseline cohorts and later aggregate summaries are separate evidence cuts.

## Offline checks

Requirements: Python 3 and Node.js 20.11 or newer. No additional Python dependencies are needed for these commands, and they make no network requests.

```sh
python3 reproducibility/verify_release.py
node reproducibility/node-matrix/summarize.mjs
node reproducibility/node-matrix/summarize-tls.mjs
python3 reproducibility/as-algorithms-v3/verify_aggregates.py
python3 -B reproducibility/runtime-matrix-v2/test_observer.py
```

The Node scripts read `data/client-runtime-observations.csv` and `data/authority-tls-observations.csv`. They check the historical 30-row Node panel and 251-authority mixed TLS frame. The AS verifier checks the earlier 104-document aggregate cohort, not the later 1,493-document census. The release verifier checks hashes, aggregate arithmetic and selected cross-file relationships. None reconstructs excluded original observations.

## Owned signature-policy laboratory

Use a fresh Python 3.12 environment and the recorded dependency lock:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r reproducibility/owned-policy-lab/requirements.lock
python reproducibility/owned-policy-lab/policy_lab.py --output /tmp/policy-lab-results.json
```

Installation requires network access. The experiment itself makes no network calls: it generates ephemeral Ed25519 and ML-DSA-65 keys in memory and evaluates eleven synthetic Agent Card cases. Compare its `rows` acceptance booleans with `data/signature-policy-lab-reference.csv`. Fresh keys and signatures are random, so compare the case matrix rather than byte hashes. No keys or raw cards are written by the lab.

The tested SDK's any-valid-supported-signature behavior and its backend's ML-DSA support are separate questions. Local require-PQ and require-both are explicitly implemented local policies, not SDK features or provider-identity guarantees. This synthetic lab is separate from the public Agent Card field study.

## Owned runtime and certificate fixtures

- [Runtime matrix](runtime-matrix-v2/README.md): pinned clients and wire-observer controls. Owned localhost fixtures are the default. Public cohort measurements require an explicit opt-in.
- [Private-PKI matrix](private-pki-lab/README.md): temporary synthetic certificate chains on loopback with fixed X25519 key establishment.
- [Paired Java transports](java-v3/README.md): pinned JDK configurations and owned calibration, with a separate opt-in for the public cohort.

These Linux bootstrap scripts install system packages and download pinned dependencies. Run them only in disposable environments suited to the documented configuration. Installation and complete lab execution were not repeated for this publication; see `VALIDATION.json`. Historical configuration results do not establish current dependency availability or present-day product behavior.

Generated artifacts can contain packet captures, addresses, certificates and detailed logs. Keep them outside the curated release. The repository excludes the original full-census raw archive, Agent Card bodies and key material, and installed-client operator logs. The released aggregate data cannot reproduce those excluded inputs. Original code and software-use documentation are under MIT; curated observations and results are under CC BY 4.0.
