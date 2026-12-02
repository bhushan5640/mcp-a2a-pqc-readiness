# Release scope: 29 November 2026

The [current presentation PDF](slides/PKI-PQC-Amsterdam-FINAL.pdf) is the 2 December export. The packaging and evidence notes below describe the 29 November release.

This release combines the previously reviewed V3.1 data and reproduction package with later aggregate evidence and the unmodified 27 November presentation PDF. The existing November VS Code retest note is preserved byte for byte.

## Evidence dates and cohorts

- Historical baseline: 15-16 October. The 251-authority mixed MCP/A2A TLS frame and ten-authority runtime panel are not the later MCP census. Baseline data files and reproduction source files retain their reviewed bytes; the reproduction README corrects obsolete paths and draft-licence wording.
- Full MCP census: 16-17 October. Included tables and selected summary fields come from the reviewed aggregate outputs. Network attribution uses published-range snapshots from 20 October.
- Installed and hosted client configurations: 16 October. The public findings document preserves exact builds, distinct private-root and public-WebPKI treatments, and failed or extended attempts. The 20 October enterprise-image rows are separately identified.
- Agent Cards: partial frame frozen 20 October. Released counts are recomputed from the retained-host and signature-verification tables, excluding three same-body catch-all hosts. The unscreened 27-signed-host summary is not used as the retained-frame denominator.
- VS Code follow-up: 11 November, separate from October measurements.
- Slides: 27 November export, 29 PDF pages including the backup divider. Slide labels end at 28. The slide PDF is not regenerated or edited in this release.

## Reproduction boundary

The package provides historical curated observations, offline consistency checks and owned synthetic labs. It does not contain the complete historical collection archive. Full-census aggregation cannot be rerun from raw responses in this export; Agent Card cryptographic verification cannot be repeated against excluded cards and keys. Installed-client rows are documented results and methods, not a portable automated replay of hosted products.

The original package manifest was checked against all 68 listed members before selecting its data and reproduction files. The six included full-census CSV tables were checked against their recorded source hashes. The release adds a new manifest, provenance map and offline verifier. Historical review approval is not represented as a new independent scientific review of this combined release.

Current validation is recorded in [VALIDATION.json](VALIDATION.json). Linux bootstrap installation, live endpoint measurements and the dependency-requiring cryptographic lab are not rerun for publication. Their historical results remain dated historical evidence.

## Exclusions

No private research Git history, credentials, environment files, private keys, raw packet captures, operator logs, private correspondence, account configuration, host-level Agent Card lists, or raw OAuth responses are included. The older PowerPoint, speaker scripts, presentation drafts and raw font files are omitted. The latest PDF is the only slide deck in this release.

[SOURCE-PROVENANCE.json](SOURCE-PROVENANCE.json) records input hashes and transformations. Source paths identify historical local inputs; they are not claims that those files are distributed. [MANIFEST.json](MANIFEST.json) hashes every released file except itself.
