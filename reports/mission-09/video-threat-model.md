# Mission 09 Video Threat Model & Support Contract (`M09-T03`, `M09-T04`)

**Date:** 2026-12-13  
**Contract Version:** `cryptolens.video.v1`  

## 1. Threat Vectors
| ID | Vector | Mechanism & Impact | Control Implemented |
|---|---|---|---|
| **T-V01** | BMFF Integer / Box Size Overflow | Crafted `size=1` (`u64::MAX`) or malformed `stsz`/`stts` count triggers OOM or wraparound | Checked `u64`/`u128` math, `max_file_bytes`, `max_sample_table_entries`, zero-size nested rejection in `crates/cryptolens-video/src/bmff.rs` |
| **T-V02** | Infinite Box Recursion / DoS | Deeply nested boxes or `size == 0` sub-box trap parser forever | `max_bmff_boxes`, `max_box_depth`, strict `box_end > pos` monotonic progression |
| **T-V03** | Decoded Video RAM Exhaustion | 10s–60s clip at 1080p/4K decoded completely into Python list/array | Streaming bounded iterator + explicit `DecodedFrame.release()` + `max_frames_to_decode` + pixel/duration limits |
| **T-V04** | Command / URL Injection in Decoder | Attacker passes `https://`, `rtsp://`, `concat:`, or `pipe:` to FFmpeg/FFprobe | `FORBIDDEN_URI_PREFIXES` normalized path guard + `shell=False` + fixed arg arrays + `-protocol_whitelist file,pipe` |
| **T-V05** | Encrypted / DRM or Multi-Track Smuggling | `sinf`/`encv`, unverified second hidden video track, or non-H.264 stream (`hev1`) | Explicit `Unsupported` (`UNSUPPORTED_ENCRYPTED_VIDEO_TRACK`, `UNSUPPORTED_MULTI_VIDEO_TRACKS`, `UNSUPPORTED_VIDEO_CODEC`) |
| **T-V06** | Metadata / EXIF Strip Forgery Assumption | Stripping C2PA from legitimate clip mislabeled as tampered (`Rule 7`) | Unsigned valid MP4 resolves cleanly to `PARTIALLY_VERIFIED` / `ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE` (`abstained=True`) |
| **T-V07** | Signed-Content Semantic Lie (`VCF-01`) | Compromised or misleading signer signs pre-spliced footage with valid C2PA (`Rule 6`) | Preserves valid C2PA byte binding while raising `VCF-01_VALID_PROVENANCE_SUSPICIOUS_VISUAL` & human review |
| **T-V08** | Broken Hard Binding Concealed by Clean Pixels (`VCF-02`) | `mdat` tampered while passive heuristics show no jumps | Crypto hard binding dominates (`INVALID_PROVENANCE_BMFF_MISMATCH`) + raises `VCF-02` |
| **T-V09** | Unsampled Interval Concealment | Sparse 12-frame sampling leaves middle gaps unchecked while pretending full verification | Explicit `unexamined_intervals` labeled `UNKNOWN_UNSAMPLED` + `VCF-05_RESOURCE_LIMITED_PARTIAL_COVERAGE` |
| **T-V10** | Uncalibrated Scalar Confidence Fabrication | Averaging C2PA + JSD + Optical Flow + ELA into "85% Real" (`Rule 16`) | Enforced `"calibrated_video_score": null` across Draft 2020-12 schema & reconciliation engine |

## 2. Explicit State Differentiation (`VideoSupportStatus`)
- `SUPPORTED`: Passes v1 MP4 + H.264/AVC monolithic bounds before C2PA verification.
- `UNSUPPORTED`: Fragmented `moof` (`allow_fragmented_mp4=false`), multi-track video, `sinf`/`encv` encrypted track, or non-H.264 codec (`hev1`).
- `MALFORMED`: Truncated headers, bad `ftyp`/`moov`/`mdat` framing, zero-sized nested boxes, missing dimensions, broken sample tables.
- `RESOURCE_LIMIT_EXCEEDED`: Empty/oversized file, excessive box count/depth, `stsz`/`stts` bounds overflow, width/height/pixel/duration cap breach.
- `PARTIALLY_VERIFIED`: Supported MP4 where C2PA manifest is absent or fails policy trust/revocation/signature checks (`NO_PROVENANCE != TAMPERED`).
- `SUCCESSFULLY_VERIFIED`: Supported MP4 with valid claim signature, `c2pa.hash.bmff*` match, offline trust anchor match, and zero crypto errors.
