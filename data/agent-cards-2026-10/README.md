# Partial Agent Card frame: 20 October 2026

The talk's frame covered approximately 6.1 million visited names from a chosen 7.3 million-name CT/Tranco frame. It was partial, from one vantage, and not deduplicated by operator.

The parsed-host table has 1,042 hosts. Excluding three exact-body catch-all matches leaves **1,039 retained hosts**, including **283 with flagged controls**. Among retained hosts, **26 served signature entries**: seven had at least one raw-JCS-valid signature, four had invalid signatures and 15 had no resolved permitted key. No ML-DSA entries were observed. One SDK-projection-valid entry does not add an eighth valid host.

`summary.json` is recomputed from the frozen screened-host and per-signature verification CSVs. It distinguishes host counts from signature-entry counts. A host may serve multiple documents or signatures. The historical unscreened summary's 27 signed hosts and eight valid documents are different units or populations.

Raw JCS removes the top-level `signatures` member before canonicalization. SDK projection canonicalizes the compatibility-parser representation; those representations can differ. Key resolution used inline JWK or `did:key` material, or bounded same-origin HTTPS JWKS retrieval. Mathematical validity with the selected key does not establish a trusted provider identity.

This public export contains aggregate counts only. It omits host lists, document bodies, keys and signatures, so it cannot reproduce cryptographic verification of the original public cards. The separate [owned policy lab](../../reproducibility/README.md) reproduces synthetic acceptance-policy behavior; it is not a replay of this field frame.
