# CRYPTOLENS Spatial Integrity Threat Model (`M03-T04`)

**Primary Skills:** `cryptolens-spatial-integrity`, `cryptolens-applied-cryptography`, `cryptolens-adversarial-testing`, `gravitas-highstakes`

## 1. Entities & Trust Assumptions

- **Reference Image & Commitment Authority**: Author/camera holding a research signing key emits `SpatialCommitmentV1` inside a signed C2PA custom assertion (or explicitly trusted test anchor), binding `reference_id`, `canonical_profile_id`, `(width, height, pixel_format)`, `(tile_w, tile_h)`, `tree_size`, and `merkle_root`.
- **Adversary Capabilities**: Can modify candidate pixels, crop/resize/recompress images, reorder/duplicate tiles, replay valid tiles or proofs across images, truncate or inflate proofs, forge unauthenticated sidecar JSON, or exploit odd-tree ambiguity — **except** breaking SHA-256 preimage/collision resistance or forging trusted CA signatures (`Rule 10`, security assumptions).

## 2. Attack Matrix & Protocol Mitigations

| Attack Vector | Description / Exploitation Path | Mitigation in `cryptolens.spatial.merkle.v1` | Expected Verifier Outcome |
|---|---|---|---|
| **A01 — Tile Permutation / Reordering** | Swapping authentic tile `(0,0)` into `(1,1)` within the same image. | Every leaf hash binds big-endian `(row, col)` and `index`. | Both swapped tiles yield `VERIFIED_REFERENCE_MISMATCH`. |
| **A02 — Cross-Image Collage / Replay** | Copying valid tile `(r,c)` and proof from trusted Image A into Image B (same dimensions/tile size). | Every leaf hash binds `reference_id` (`sha256:...`), `width`, `height`, `tree_size`. | Inclusion proof or root check against Image B's commitment fails (`INVALID_PROOF` / mismatch). |
| **A03 — Edge / Dimension Ambiguity** | Cropping or padding an edge tile cleanly to alias `width`/`height` or edge dimensions. | Leaf preimage binds `(width, height, actual_tile_w, actual_tile_h, tile_bytes.len())`. | Geometry check returns `UNSUPPORTED_GEOMETRY` immediately; raw leaf fails even if coerced. |
| **A04 — CVE-2012-2459 Tree-Size Malleability** | Appending duplicate trailing nodes/leaves in odd-length trees to fake an altered `tree_size`. | RFC 9162 canonical `k = 2^floor(log2(n-1))` split + explicit `u64(tree_size)` bound in every leaf + exact path depth/direction check. | Malleated tree_size / forged path length returns `INVALID_PROOF`. |
| **A05 — Leaf / Internal Node Confusion** | Submitting a 64-byte leaf formatted to resemble `(left \|\| right)` internal hashes. | Leaf prefix `0x00 \|\| "CRYPTOLENS-SPATIAL-LEAF-V1"` vs Node prefix `0x01 \|\| "CRYPTOLENS-SPATIAL-NODE-V1"`. | Domain-separated hash outputs prevent type confusion. |
| **A06 — Unauthenticated Proof -> False Mismatch** | Attacker sends corrupted `reference_leaf_sha256` + bad path claiming clean region was altered (DoS / false tamper framing). | Selective verifier requires inclusion path to reconstruct `committed_root` BEFORE comparing against candidate tile. | Unauthenticated entry classified strictly as **`INVALID_PROOF`**, NOT `VERIFIED_REFERENCE_MISMATCH`. |
| **A07 — Root-Only Localization Illusion** | Tool claims broken signed `merkle_root` identifies changed coordinates. | `ROOT_ONLY` mode explicitly disables regional output and emits `ROOT_ONLY_BROKEN_UNLOCALIZABLE`. | Zero regions flagged altered; explicit operational limitation recorded. |
| **A08 — Attacker Sidecar / Reference Substitution** | Serving a valid spatial proof tree computed against an *unrelated or attacker-signed* reference image. | C2PA assertion binds `reference_id` & `merkle_root` under `TrustPolicyConfig`; untrusted reference anchor downgrades trust / rejects assertion binding. | Surfaced as untrusted reference or `SPATIAL_PROOF_UNTRUSTED_REFERENCE` conflict/downgrade, never `VERIFIED_UNCHANGED` trust. |
| **A09 — Duplicate Coordinate / Proof DoS** | Supplying $10^7$ selective proof entries, duplicated `(r,c)` entries, or 100k x 100k pixel headers. | Pre-allocation `checked_mul` pixel caps (`max_total_pixels`), `max_tiles`, duplicate coordinate rejection, max `audit_path.len() <= 32`. | Clean bounded `BoundsViolation` / `INVALID_PROOF` rejection in $<10$ ms. |
| **A10 — EXIF / Color-Space Desync** | Changing EXIF Orientation tag without rotating raster pixels, or decoder rounding differences. | Canonicalization profile `rgba8-exif-baked-srgb-v1` (or strict raw pixel profile with explicit decoder note) bakes orientation BEFORE tiling & binds profile ID into every leaf. | Orientation-induced pixel changes deterministically localize or mark `UNSUPPORTED_GEOMETRY`. |
