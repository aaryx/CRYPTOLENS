# C2PA Spatial Commitment Assertion Architecture (`M03-T08`)

**Assertion Label:** `org.cryptolens.spatial.commitment.v1`  
**Primary Skills:** `cryptolens-c2pa-provenance`, `cryptolens-spatial-integrity`, `cryptolens-pki-trust-policy`, `gravitas-highstakes`

## 1. Avoiding Circular Hash Dependencies

C2PA `c2pa.hash.data` authenticates raw container bytes excluding only the `c2pa` JUMBF box (`APP11` in JPEG, `caBX` in PNG). Computing a file-byte digest inside an assertion would create a circular dependency. Instead, `sign_research_asset_with_spatial_commitment`:

1. Decodes & canonicalizes source pixels *prior* to manifest embedding ([canonicalize_image_bytes](../../crates/cryptolens-spatial/src/canonical.rs)), yielding `RGBA8` pixels and `reference_id = sha256(canonical.pixels)`.
2. Constructs `SpatialCommitment` (`cryptolens.spatial.merkle.v1`), optional `proof_bundle_digest_sha256`, and optional compact `embedded_leaf_hashes`.
3. Signs the manifest assertion `org.cryptolens.spatial.commitment.v1` alongside `c2pa.actions.v2` via ephemeral `ES256` research keys.

Because C2PA embedding preserves lossless PNG pixels identically (excluding `caBX`), re-canonicalizing the signed PNG yields the exact same `merkle_root`.

## 2. Independent Separation During Verification

`verify_candidate_against_c2pa_reference` enforces four independent checks:
1. **Candidate C2PA provenance**: Evaluates candidate manifest presence, hard binding, and trust independently. An unsigned/manipulated candidate never gains `VERIFIED_PROVENANCE` solely because the reference signature passes.
2. **Reference C2PA signature & trust**: Extracts `org.cryptolens.spatial.commitment.v1` only after checking reference claim signature & PKI trust status (`TrustPolicyConfig`). Untrusted reference signers downgrade trust cleanly (`INV-SP-06`).
3. **Detached sidecar anti-substitution check**: Any caller-supplied `SpatialProofBundle` MUST equal `assertion.commitment` AND match `assertion.proof_bundle_digest_sha256` (when present) before verification begins; substituted sidecars fail closed as `Failed` (`spatial-sidecar-substitution`).
4. **Spatial Merkle verification & reconciliation**: Classifies tiles into `VERIFIED_UNCHANGED`, `VERIFIED_REFERENCE_MISMATCH`, `INVALID_PROOF`, `UNKNOWN_REGION`, or `UNSUPPORTED_GEOMETRY`, preserving `ROOT_ONLY` unlocalizability (`INV-SP-01`) and reconciles cleanly via `cryptolens-policy`.
