---
name: cryptolens-spatial-integrity
description: Use when designing, analyzing, or auditing authenticated image tiles, Merkle-tree region verification, coordinate/orientation binding, or comparing exact cryptographic spatial proofs against perceptual matching in CRYPTOLENS.
license: MIT
compatibility: Analytical & reference verification; pairs with Rust hashing/proptest tooling.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: spatial-integrity
---

# CRYPTOLENS Spatial Integrity

Designs and evaluates region-level cryptographic image verification, explicitly separating exact tile proofs from transformation-tolerant perceptual matching and enforcing prior-art rigor.

## Scope Boundaries
- **In scope**: Canonical pixel representations, tile partitioning, Merkle tree construction & inclusion proofs, coordinate/dimension/orientation binding, cross-image substitution resistance, signed reference requirements, metadata vs. pixel integrity separation, and exact vs. perceptual matching boundaries.
- **Out of scope**: Passive tampering detection without cryptographic references (use `cryptolens-tamper-localization`), watermark payload embedding (use `cryptolens-watermarking`), and general primitive selection (use `cryptolens-applied-cryptography`).

## Required Prerequisites
- Explicit statement of what reference artifact is available at verification time (signed tile-root + per-tile leaf hashes, authenticated region manifest, or full signed reference). **A signed Merkle root alone cannot localize which tiles changed unless authenticated tile hashes or sibling proofs are supplied.**
- Prior-art review against PhotoProof (Naveh & Tromer, 2016) and existing hierarchical/block authentication literature before making novelty claims.

## Step-by-Step Workflow
1. **Define canonical pixel & geometry input**: Fix exact pixel layout (e.g., RGBA8/RGB8, channel order, color profile/EXIF orientation baked or explicitly bound, image `width`, `height`, `tile_w`, `tile_h`).
2. **Bind spatial coordinates & image context**: Compute each leaf hash over `H(LEAF_TAG || image_nonce_or_id || width || height || tile_row || tile_col || canonical_tile_bytes)` so tiles cannot be permuted or transplanted across images ("collage attack").
3. **Separate internal nodes from leaves**: Use `H(NODE_TAG || left_hash || right_hash)` with distinct domain tag (`NODE_TAG != LEAF_TAG`) and explicit tree-depth/index handling.
4. **Verify reference availability**: Confirm that the verifier possesses either (a) the signed authenticated leaf hashes / full reference, or (b) valid Merkle inclusion proofs for claimed unmodified regions; document what cannot be localized when only a root hash is present.
5. **Separate exact integrity from perceptual similarity**: Never label a perceptual hash match (pHash/dHash/neural embedding) as cryptographic integrity; represent exact matches as `CRYPTO_TILE_INTACT` and perceptual matches as `PERCEPTUAL_SIMILARITY_ONLY` with explicit transform tolerance.
6. **Audit transformation assumptions**: Document exact failure under recompression, chroma subsampling (4:2:0), EXIF rotation, or 1-pixel crop unless covered by a formal authenticated transformation proof (e.g., PhotoProof/ZK or declared transform).

## Security Considerations
- **Collage / tile-substitution attack**: Omitting `image_id` or `(row, col)` lets an adversary splice an authentically signed tile from image A (or position `(0,0)`) into image B (or position `(3,4)`).
- **Signed root without leaf hashes**: With only a signed root hash, any single bit flip invalidates the root without telling the verifier which tile was altered.
- **EXIF orientation desync**: Hashing raw unrotated pixels while display software applies EXIF orientation creates silent spatial misalignment.

## Common Failure Cases
- **Claiming localization from root-only verification**: Treating a failed root digest as localization evidence.
- **Conflating Merkle trees with research novelty**: Presenting standard block Merkle hashing as a novel theoretical breakthrough without prior-art differentiation.
- **Unbound partial/edge tiles**: Padding boundary tiles ambiguously without binding original `width` and `height`.
- **Recompression fragility**: Assuming exact tile hashes survive WhatsApp/social JPEG re-encoding without documenting exact vs. perceptual trade-offs.

## Expected Output Format
- **Spatial Integrity Verification Record**: `reference_mode (FULL_LEAVES / SUBSET_PROOFS / ROOT_ONLY) | canonical_geometry | root_signature_valid | intact_tile_count | modified_or_missing_tiles | unlocalizable_reason | perceptual_fallback_used`

## Validation Requirements
- Property-based tests (`property-based-testing`) verifying: any single-bit pixel change alters the affected tile & root; tile swaps (`(r1,c1) <-> (r2,c2)`) fail verification; cross-image tile reuse fails verification; root-only mode explicitly reports inability to localize.

## Authoritative Reference Index
- Naveh & Tromer (2016), *PhotoProof: Cryptographic Image Authentication for Any Set of Permissible Transformations*, IEEE S&P 2016: https://www.cs.tau.ac.il/~tromer/papers/photoproof-oakland16.pdf
- C2PA Technical Specification (Asset & Region Hashing): https://spec.c2pa.org/
- CRYPTOLENS Permanent Operating Rule 9.

## Positive Activation Examples
- "Design the leaf-hashing domain separation and coordinate binding for 64x64 image tiles."
- "Explain why a signed Merkle root without leaf hashes cannot localize a spliced region."

## Negative Activation Examples
- "Detect splicing in an unauthenticated JPEG using Noiseprint++." -> Use `cryptolens-tamper-localization`.
- "Embed a 100-bit watermark resilient to JPEG Q=50." -> Use `cryptolens-watermarking`.

## Cross-Skill Dependencies
- Requires: `cryptolens-applied-cryptography`, `cryptolens-research-integrity`, `property-based-testing`.
- Feeds into: `cryptolens-evidence-fusion`, `cryptolens-evidence-reporting`.
