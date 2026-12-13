# ADR-005: CHRONOS Bounded Short-Video Provenance & Spatiotemporal Verification Engine

**Status:** Accepted (`Mission 09: CHRONOS`)  
**Date:** 2026-12-13  
**Deciders:** CRYPTOLENS Engineering & Applied Cryptography Team  

## Context
CRYPTOLENS previously authenticated only static raster images (`JPEG`, `PNG`). Extending to video introduces unbounded memory bombs (decoded frames at 1080p/4K), complex container attack surfaces (`ISO-BMFF` boxes), VFR timestamp jitter, codec heterogeneity (`H.264/AVC` vs `HEVC`/encrypted tracks), browser main-thread blocking, and lossy H.264 compression confounders alongside GPL licensing boundaries in system FFmpeg binaries.

## Decisions
1. **Pure-Rust `#![forbid(unsafe_code)]` Bounded BMFF Inspector (`cryptolens-video`):**
   - Implements explicit box parsing (`ftyp`, `mvhd`, `moov`, `trak`, `tkhd`, `mdhd`, `hdlr`, `stsd`/`avcC`, `stts`, `ctts`, `stsc`, `stsz`, `stco`/`co64`, `stss`, `mdat`, `uuid`, `moof`, `sinf`) with depth, count, file-size, duration, pixel-dimension, and checked `u64`/`u128` overflow bounds.
   - Separates `VideoSupportStatus` states cleanly: `Supported`, `Unsupported`, `Malformed`, `ResourceLimitExceeded`, `PartiallyVerified`, and `SuccessfullyVerified`. Fragmented `fMP4` (`moof`), encrypted (`sinf`/`encv`), multi-track video, and non-H.264 tracks fail closed cleanly without guessing.
   - Extracts bounded `Mp4WebCodecsIndex` sample tables (`avcC` extradata hex + chunk/sample offsets + PTS/duration) so browser workers decode H.264 locally via WebCodecs without bunding FFmpeg WASM.

2. **Standard C2PA BMFF Provenance (`cryptolens-provenance::video_c2pa`):**
   - Uses pinned pure-Rust `c2pa` (`0.92.5`, `rust_native_crypto`) validating `c2pa.hash.bmff*` assertions, COSE signatures, claimed actions, ingredient DAGs, and offline PKI trust policy without introducing proprietary trust bypasses.
   - Companion experimental sequence commitment (`cryptolens.temporal.merkle.v1`) binds per-frame RGBA8 SHA-256 digests + indices + `pts_us` + `duration_us` + dimensions into an RFC 9162 Merkle root; explicitly disclosed as exact-decode fragile (does not survive lossy recompression).

3. **No-GPL Bounded Decoding & Adaptive Sampling (`src/cryptolens_ref/video/`):**
   - Never distributes `ffmpeg`/`ffprobe` GPL binaries; invokes external `ffprobe` only when present with `shell=False`, fixed argument vectors, URI protocol blocking (`http://`, `https://`, `rtsp://`, etc.), and cooperative cancellation.
   - Streams decoded frames one-by-one with explicit `try/finally` disposal (`DecodedFrame.release()`).
   - Evaluates `uniform`, `keyframe`, `scene_aware`, and `dense_bounded` strategies while labeling unexamined intervals explicitly as `UNKNOWN_UNSAMPLED`.

4. **Qualitative Non-Averaging Video Reconciliation (`cryptolens.video_verification_report.v1`):**
   - Preserves `calibrated_video_score = null` and `skipped_stages_imply_authenticity = false`.
   - Enforces explicit conflict codes (`VCF-01` valid C2PA + visual anomaly, `VCF-02` broken BMFF + clean visuals, `VCF-04` multi-frame watermark locator contradiction / unavailability, `VCF-05` resource-limited `UNKNOWN_UNSAMPLED` partial coverage).
   - Avoids smoothing across frame-level localization maps so brief 2-frame splices remain visible.

5. **Compact Pretrained Video-Forensic Model Gate (`M09-T15` Negative Result Preserved):**
   - Audited `<50 MB` permissive (`MIT`/`Apache-2.0` code+weights) pixel manipulation localization checkpoints; confirmed no suitable off-the-shelf pre-trained ONNX weight package exists matching our licensing + size envelope without prohibited custom training or NC/research restrictions. Defaults to classical ELA + noise residual signals (`TruFor` strictly opt-in research mode).

## Consequences
- Native Rust CLI (`inspect-video`, `verify-video`, `sign-video`, `temporal-commit`, `temporal-verify`) and WASM browser build share identical BMFF, C2PA, and temporal commitment verification semantics.
- Browser Chrome lab executes local MP4 inspection, WebCodecs bounded decode, TrustMark Q frame probes, and clickable timeline seek offline with zero network egress.
