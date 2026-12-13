# Video Adversarial Testing Summary (`M09-T04`, `M09-T06`, `M09-T11`–`T14`)

## 1. Rust Container & Cryptographic Cases
- **Malformed / Resource-Limit (`crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs`):** Oversized `u64::MAX` largesize, nested zero-size boxes, truncated `stsd`/`stts`/`stsz`/`stss` tables, zero/exceeded pixel bounds, >duration caps, random 0–2048 byte `proptest` fuzzing.
- **Unsupported Rejection:** Fragmented `moof` (when disallowed), `sinf`/`encv` encrypted tracks, multi-track video, non-H.264 `hev1`.
- **C2PA Video Attacks (`crates/cryptolens-provenance/tests/video_c2pa_tests.rs`, `tests/test_m09_video_c2pa_and_bmff.py`):** Unsigned MP4 (`NO_HARD_BINDING`), `mdat` byte tampering (`bmff_hard_binding_valid=false`), untrusted root CA cert, wrong anchor, 2-hop edited ingredient lineage, corrupted temporal frame Merkle digest/order/timestamp/deletion.

## 2. Confirmatory Corpus & Python Adversarial Coverage (`192` Clips)
- **Attack Regimes Evaluated (`16` Clusters Each):** `attack_segment_splice` (`1.000` recall), `attack_frame_insertion_flash` (`1.000` recall), `attack_frame_spatial_splice` (`0.688`), `attack_frame_duplication` (`0.563`), `attack_temporal_reorder` (`0.688`), `attack_c2pa_signed_broken_mdat` (`1.000` broken crypto, `0.688` pure `VCF-02`), `attack_c2pa_signed_plus_splice` (`1.000` `VCF-01`).
- **Benign Transform Controls (`16` Clusters Each):** `clean_unsigned`, `clean_signed_c2pa`, `benign_crf28_recompress`, `benign_exposure_fade`, `benign_static_hold` — all yielded **`0.0000` Major Violation Rate**.
