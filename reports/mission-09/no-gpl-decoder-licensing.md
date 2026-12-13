# Zero-GPL Decoder Architecture & Licensing Boundary (`M09-T05`)

**Date:** 2026-12-13  

## 1. License Boundary Findings
- Host inspection confirmed installed system `ffmpeg` / `ffprobe` (`9.0.2-full_build-www.gyan.dev`) is compiled with **`--enable-gpl --enable-version3` (GPLv3)** because of `libx264`/`libx265`.
- CRYPTOLENS (`Apache-2.0` / `MIT`) **must never bundle or redistribute GPLv3 `ffmpeg` binaries or static GPL libraries**.

## 2. Enforced Technical Isolation
1. **Pure-Rust Structural Inspection & Browser Demuxing (`cryptolens-video`):** Handles container box parsing and H.264/AVC `avcC` + sample index extraction strictly in Apache-2.0/MIT Rust with zero FFmpeg linkage.
2. **Isolated System Subprocess Boundary (`src/cryptolens_ref/video/decoder.py`):**
   - Invokes external host `ffprobe`/`ffmpeg` *only* when present on the researcher's machine.
   - Always enforces `shell=False`, fixed argument arrays, explicit timeouts (`15.0s` default), `-protocol_whitelist file,pipe`, and normalized URI blocking (`FORBIDDEN_URI_PREFIXES`).
   - Browser lab delegates H.264 pixel decode solely to the local sandboxed **WebCodecs `VideoDecoder` API**, failing cleanly with explicit `UNKNOWN_UNSAMPLED` gaps if codec support is absent.
3. **CI / Repository Binary Audit:** [`tests/test_m09_decoder_sampling_forensics.py`](../../tests/test_m09_decoder_sampling_forensics.py) asserts zero `ffmpeg`/`ffprobe` binaries are tracked via `git ls-files`.
