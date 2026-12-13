# Experimental Temporal Frame Sequence Merkle Commitment (`M09-T08`)

**Protocol Version:** `cryptolens.temporal.merkle.v1`  
**Implementation:** [`crates/cryptolens-video/src/temporal_commit.rs`](../../crates/cryptolens-video/src/temporal_commit.rs)  

## 1. Construction & Security Properties
- Each frame entry `TemporalFrameDigest` commits `frame_index` (`u32`), `pts_us` (`u64`), `duration_us` (`u64`), `width` (`u32`), `height` (`u32`), and `frame_rgba8_sha256` under domain separator `CRYPTOLENS-TEMPORAL-LEAF-V1\0`.
- Leaves combine into an RFC 9162 domain-separated Merkle tree root (`merkle_root`).
- Verified in `crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs` and CLI parity test `tests/test_m09_video_c2pa_and_bmff.py`:
  - Detects frame reordering (`ordering_mismatch = true`)
  - Detects PTS edits (`timestamp_mismatch = true`)
  - Detects deleted/inserted frames (`count_mismatch = true`)
  - Detects single-frame pixel hash changes (`mismatched_frame_indices`)

## 2. Explicit Research Disclosure
- `guarantees_decoded_frames_only = true`
- `survives_lossy_recompression = false`
- This experimental proof authenticates exact uncompressed frame sequences only (e.g., lossless archival/raw sensor streams); lossy H.264 transcoding invalidates exact RGBA8 digests by construction.
