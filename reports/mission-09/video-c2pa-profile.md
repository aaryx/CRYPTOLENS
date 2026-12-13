# Video C2PA Implementation Profile (`M09-T06`, `M09-T07`, `M09-T08`)

**Date:** 2026-12-13  
**Crate:** [`crates/cryptolens-provenance/src/video_c2pa.rs`](../../crates/cryptolens-provenance/src/video_c2pa.rs)  
**CLI & WASM Parity:** Identical `c2pa-rs 0.92.5` (`rust_native_crypto`) logic across `cryptolens-fixtures verify-video` and `wasm.verify_video_c2pa_in_wasm`.

## 1. Verified C2PA Video Capabilities
- **Hard Bindings:** Validates BMFF content bindings (`assertion.bmffHash.match`, `assertion.bmffHash.mismatch`, `assertion.boxesHash.*`, `claim.hardBindings.missing`).
- **Signatures & PKI Policy:** Validates embedded COSE signatures and delegates X.509 path, KeyUsage, EKU, freshness, offline revocation gap (`RevocationStatus::SkippedOffline`), and anchor checking to `TrustPolicyConfig`.
- **Actions & Lineage:** Extracts declared `c2pa.actions` (`c2pa.created`, etc.) and ingredient graph depth/edges (`sample_edited_parent_160x120.mp4` verified with 2-hop parent provenance).
- **Ephemeral Signing Research Mode:** `cryptolens-fixtures sign-video` signs local MP4s using explicit research certificates (no private keys are committed to Git).

## 2. Companion Experimental Temporal Merkle Commitment (`cryptolens.temporal.merkle.v1`)
- Implemented in [`crates/cryptolens-video/src/temporal_commit.rs`](../../crates/cryptolens-video/src/temporal_commit.rs) and exposed via `temporal-commit`, `temporal-verify`, and `verify_temporal_commitment_in_wasm`.
- Binds `frame_index`, `pts_us`, `duration_us`, `width`, `height`, and `frame_rgba8_sha256` with domain separator `CRYPTOLENS-TEMPORAL-LEAF-V1\0` into an RFC 9162 Merkle root.
- **Explicit Scope Boundary:** `survives_lossy_recompression = false` and `guarantees_decoded_frames_only = true`. Verified in unit tests to catch single-frame digest corruption, timestamp edits, frame swaps, and frame deletions cleanly, while never pretending to substitute for lossy C2PA BMFF hashes.
