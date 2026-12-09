# CRYPTOLENS Spatial Integrity Protocol Specification (`cryptolens.spatial.merkle.v1`)

**Version:** `cryptolens.spatial.merkle.v1`  
**Status:** Mission 03 Reference Protocol (`M03-T04`, `M03-T06`, `M03-T07`)  
**Prerequisite Canon:** [Canonical Image Profile v1](canonical-image-profile-v1.md)

## 1. Cryptographic Primitives & Encoding Rules

1. **Hash Function (`hash_alg`)**: `sha256` (FIPS 180-4 SHA-256 via audited `sha2` RustCrypto / Python `hashlib.sha256`). Homegrown primitives are strictly prohibited (`Rule 10`).
2. **Binary Framing**: All integer fields are unsigned fixed-width big-endian (`u16_be`, `u32_be`, `u64_be`). All UTF-8 strings use `u16_be(byte_len) || utf8_bytes` length prefixing. Unframed string concatenation is forbidden.
3. **Domain Separation (`RFC 9162` §2.1 Extended)**:
   - **Leaf Hash (`0x00`)**:
     ```
     leaf_preimage = 0x00u8
       || b"CRYPTOLENS-SPATIAL-LEAF-V1" (26 bytes)
       || len_u16_be("cryptolens.spatial.merkle.v1") || b"cryptolens.spatial.merkle.v1"
       || len_u16_be(canonical_profile_id) || canonical_profile_id_bytes
       || len_u16_be("sha256") || b"sha256"
       || len_u16_be(reference_id) || reference_id_bytes   // MUST be "^sha256:[0-9a-f]{64}$"
       || u32_be(width) || u32_be(height)
       || u8(pixel_format_code)                            // 1 = RGBA8, 2 = RGB8
       || u32_be(tile_w) || u32_be(tile_h)
       || u32_be(row) || u32_be(col)
       || u32_be(actual_tile_w) || u32_be(actual_tile_h)
       || u64_be(tree_size)                                // rows * cols
       || u32_be(len(canonical_tile_bytes)) || canonical_tile_bytes
     leaf_hash = SHA-256(leaf_preimage)
     ```
   - **Internal Node Hash (`0x01`)**:
     ```
     node_preimage = 0x01u8
       || b"CRYPTOLENS-SPATIAL-NODE-V1" (26 bytes)
       || left_hash[32]
       || right_hash[32]
     node_hash = SHA-256(node_preimage)
     ```

## 2. Canonical Grid & Odd-Leaf Tree Construction (`RFC 9162`)

- Grid counts: `cols = ceil(width / tile_w)`, `rows = ceil(height / tile_h)`, `tree_size = rows * cols` (checked arithmetic; must fit `usize`/`u64`).
- Edge tiles: For boundary tile `(row, col)`, `actual_tile_w = min(tile_w, width - col * tile_w)` and `actual_tile_h = min(tile_h, height - row * tile_h)`. No phantom zero-padding bytes are appended.
- Row-major linear leaf index: `index(row, col) = row * cols + col`.
- Recursive Merkle Tree Hash `MTH(L[0..n])`:
  - `n == 1` -> `L[0]` (already domain-separated with `0x00 || LEAF_V1`).
  - `n > 1` -> let `k = 2^floor(log2(n - 1))` (the largest power of 2 strictly less than `n`), `MTH(L[0..n]) = NODE_HASH(MTH(L[0..k]), MTH(L[k..n]))`.
  - No trailing leaf duplication is permitted anywhere in tree construction or audit-path generation.

## 3. Explicit Verification Modes (`M03-T07`)

1. **`ROOT_ONLY`**: Verifies `candidate_root == commitment.merkle_root` when geometry & `canonical_profile_id` match. If mismatched, outputs `ROOT_ONLY_BROKEN_UNLOCALIZABLE` with zero tile states (`modified_tiles = None`).
2. **`FULL_AUTHENTICATED_LEAVES`**: Receives ordered leaf array of exact length `tree_size`. First validates `MTH(reference_leaves) == commitment.merkle_root`. If invalid/wrong count -> fails proof verification (`INVALID_PROOF` / whole-proof rejection, never mismatch localization). Only after full leaf authentication succeeds are each tile's `candidate_leaf[i]` and `reference_leaves[i]` compared -> `VERIFIED_UNCHANGED` vs `VERIFIED_REFERENCE_MISMATCH`.
3. **`SELECTIVE_AUTHENTICATED_PROOFS`**: Receives sparse entries `{row, col, reference_leaf_sha256, audit_path: [(side: L|R, sibling_sha256)]}`. Verifies bounds (no duplicate `(row, col)`, `row < rows`, `col < cols`, `audit_path.len() <= 32`), validates RFC 9162 inclusion path length & direction bits against `(index, tree_size)` to reconstruct root == `commitment.merkle_root`.
   - If inclusion proof fails or is malformed -> tile becomes **`INVALID_PROOF`** (even if `candidate_leaf != reference_leaf_sha256`, because `reference_leaf_sha256` itself is unauthenticated!).
   - If inclusion proof verifies against authenticated `merkle_root` -> `candidate_leaf == reference_leaf_sha256` (`VERIFIED_UNCHANGED`) vs `!=` (`VERIFIED_REFERENCE_MISMATCH`).
   - All unqueried tiles remain **`UNKNOWN_REGION`**.
