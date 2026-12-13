# Video Security & Invariant Mutation Campaign (`M09-T29`)

**Runner:** [`scripts/run_m09_mutation_campaign.py`](../../scripts/run_m09_mutation_campaign.py)  
**Machine Record:** [`reports/mission-09/video-mutation-results.json`](./video-mutation-results.json)  

## Summary & Remediation History
- Initial campaign exposed 5 surviving cases (`7/12`): missing `avc1 + sinf` encrypted test (`M09-MUT-01`), missing `w == 0` bound test (`M09-MUT-03`), missing leaf KAT check on `pts_us` (`M09-MUT-04`), redundant URI prefix catch masked `FORBIDDEN_URI_PREFIXES` (`M09-MUT-06`), and equivalent ext-only bypass (`M09-MUT-12`).
- Hardened unit suites (`crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs`, `tests/test_m09_decoder_sampling_forensics.py`) and re-ran cleanly: **`12 / 12` KILLED (`100.0%` kill rate, `0` survivors)**.

| Mutant ID | Layer | File | Defect Tested | Verdict | Elapsed (`s`) |
|---|---|---|---|---|---:|
| `M09-MUT-01` | Rust BMFF | `crates/cryptolens-video/src/bmff.rs` | Skip `sinf` encryption flag | **KILLED** | `3.53` |
| `M09-MUT-02` | Rust BMFF | `crates/cryptolens-video/src/bmff.rs` | Allow fragmented `moof` under default bounds | **KILLED** | `2.34` |
| `M09-MUT-03` | Rust BMFF | `crates/cryptolens-video/src/bmff.rs` | Skip zero width dimension guard | **KILLED** | `2.24` |
| `M09-MUT-04` | Rust Temporal | `crates/cryptolens-video/src/temporal_commit.rs` | Omit `pts_us` from temporal leaf hash | **KILLED** | `2.59` |
| `M09-MUT-05` | Rust C2PA Video | `crates/cryptolens-provenance/src/video_c2pa.rs` | Force `bmff_hard_binding_valid = true` | **KILLED** | `8.80` |
| `M09-MUT-06` | Python Decoder | `src/cryptolens_ref/video/decoder.py` | Disable `FORBIDDEN_URI_PREFIXES` | **KILLED** | `6.93` |
| `M09-MUT-07` | Python Decoder | `src/cryptolens_ref/video/decoder.py` | Disable cooperative `cancel_check` | **KILLED** | `6.78` |
| `M09-MUT-08` | Python Sampling | `src/cryptolens_ref/video/sampling.py` | Label gaps `CLEAN_ASSUMED` vs `UNKNOWN_UNSAMPLED` | **KILLED** | `5.68` |
| `M09-MUT-09` | Python Fusion | `src/cryptolens_ref/video/fusion_video.py` | Fabricate scalar `calibrated_video_score: 0.99` | **KILLED** | `3.85` |
| `M09-MUT-10` | Python Fusion | `src/cryptolens_ref/video/fusion_video.py` | Set `skipped_stages_imply_authenticity: True` | **KILLED** | `3.81` |
| `M09-MUT-11` | Python Fusion | `src/cryptolens_ref/video/fusion_video.py` | Suppress `VCF-01` valid-C2PA+splice alert | **KILLED** | `4.75` |
| `M09-MUT-12` | TS Worker | `web/src/worker.ts` | Bypass MP4 routing in Chrome Web Worker | **KILLED** | `3.14` |
