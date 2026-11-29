# Authorization-server signing-algorithm advertisements

The unit is an exact-issuer metadata document representation, deduplicated by expected issuer URI string, final metadata URL (requested URL if absent), and body SHA-256. The sample contains 104 documents and 80 exact issuer URI strings. Multiple representations and fields can overlap; neither documents nor fields count independent operators.

The four core fields describe DPoP proof signing, token-endpoint client assertion signing, OIDC ID-token signing, and request-object signing. They do not identify access-token signing. Introspection and revocation client-authentication fields are separately reported as additional matching properties. Missing means UNKNOWN; empty and invalid are separate states. Advertised values establish neither use nor enforcement nor implementation support.

Across the four core fields, 33 documents advertise at least one algorithm label and 71 omit all four. No PQ signature label appears. All observed asymmetric labels belong to RSA, ECDSA or EdDSA; HS256/384/512 are symmetric MAC labels and are not classified as quantum-broken from this observation. Per-field counts overlap. Exact labels remain verbatim; current RFC 9964 ML-DSA-44/65/87 names and legacy ML-DSA44/65/87 names are distinct.

The export contains aggregate counts and field definitions. Raw bodies, issuer URLs, source-resource relationships and per-provider records are excluded. The aggregate verifier checks internal counts; it cannot independently reconstruct the original metadata from aggregates.
