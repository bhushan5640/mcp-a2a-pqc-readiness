# The Agentic Control Plane

**Measuring post-quantum readiness in MCP and A2A**

Bhushan Lokhande, Red Sift | PKI Consortium PQC Conference, Amsterdam, 1-3 December 2026

[Download the latest slides (PDF, 27 November 2026)](slides/PKI-PQC-Amsterdam-FINAL-2026-11-27.pdf)

This repository contains the talk's curated data, findings and reproduction kits. Measurements are dated October and November 2026 observations of specific endpoints, client builds and configurations. The PDF is the latest local export, preserved without modification.

## Start here

| Material | Contents |
| --- | --- |
| [Full MCP census](data/mcp-census-2026-10/README.md) | 3,221 hybrid selections among 4,309 verified primary endpoints; 430 nonverified outcomes remain explicit. |
| [Client configurations](findings/CLIENT-CONFIGURATIONS.md) | Six installed or hosted client paths, exact builds, trial bounds and runtime comparisons. |
| [November VS Code retest](VS-CODE-MCP-TLS-RETEST-2026-11-11.md) | Separately dated follow-up, preserved from the existing repository. |
| [Agent Card frame](data/agent-cards-2026-10/README.md) | Partial retained frame: 1,039 hosts, 26 signed, seven raw-JCS-valid hosts; 283 flagged controls retained. |
| [Historical baseline](data/BASELINE-DATA-DICTIONARY.md) | Earlier TLS, runtime, OAuth metadata and private-PKI datasets. These are separate cohorts from the full census. |
| [Reproduction](reproducibility/README.md) | Offline data checks, synthetic signature-policy lab, and owned runtime and certificate-chain fixtures. |
| [Release scope](RELEASE-NOTES.md) | Evidence dates, provenance, validation and exclusions. |

Hybrid key establishment does not establish post-quantum certificate authentication. Public TLS observations describe the reached terminator, not a hidden origin. Advertised authorization dependencies are not executed OAuth flows. Mathematical card-signature validity does not establish trusted provider identity.

## Verify the package offline

From the repository root, with Python 3 and Node.js 20.11 or later:

```sh
python3 reproducibility/verify_release.py
node reproducibility/node-matrix/summarize.mjs
node reproducibility/node-matrix/summarize-tls.mjs
python3 reproducibility/as-algorithms-v3/verify_aggregates.py
python3 -B reproducibility/runtime-matrix-v2/test_observer.py
```

These commands make no network requests. They verify the released bytes and selected aggregate relationships; they do not repeat historical measurements or reconstruct excluded raw evidence. See the [reproduction guide](reproducibility/README.md) for the separate lab environments.

## Reuse

Original reproduction software and software-use documentation use the [MIT licence](LICENSE). Original curated data, study text and slides use [CC BY 4.0](DATA-LICENSE-CC-BY-4.0.md). Third-party names, marks, standards and materials retain their own rights; see [third-party notices](THIRD-PARTY-NOTICES.txt).

Please cite Bhushan Lokhande, *The Agentic Control Plane: Measuring post-quantum readiness in MCP and A2A*, PKI Consortium PQC Conference 2026, this repository, and the relevant evidence date. Publication date is not measurement date.
