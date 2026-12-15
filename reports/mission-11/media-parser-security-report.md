# Mission 11 BASTION — Media Parser & Decoder Security Report (`M11-T15`–`M11-T17`)

**Components Hardened & Audited:** `crates/cryptolens-provenance/src/ingestion.rs`, `crates/cryptolens-video/src/bmff.rs`, `crates/cryptolens-spatial/src/canonical.rs`, `src/cryptolens_ref/video/decoder.py`, `src/cryptolens_ref/spatial.py`.

## 1. Ingestion & Container Parsing Hardening

- **Pre-Decode Bounded Header Parsing (`ingestion.rs`):** Enforces `1 <= bytes.len() <= max_file_bytes` (`64 MiB`), magic-to-extension agreement (`FAILED_EXTENSION_CONTENT_MISMATCH`), `MAX_PNG_CHUNKS = 100,000`, `MAX_JPEG_MARKERS = 100,000`, `MAX_METADATA_CHUNK_BYTES = 16 MiB`, and `MAX_JUMBF_TOTAL_BYTES = 32 MiB` before invoking pixel decoding or C2PA extraction.
- **ISO-BMFF Box & Sample-Table Hardening (`bmff.rs`, `M11-T16`):**
  - Enforces bounded box depth, box count, zero-size nested rejection, largesize `>= 16` check, arithmetic overflow checks, and rejection of fragmented (`moof`), multi-video-track, encrypted (`sinf`/`encv`), or non-H.264/AVC containers.
  - **BASTION Addition (`stsz` & `stsc`):** Validates `sample_size * sample_count` (and summed variable `stsz` entry sizes) against `bounds.max_file_bytes` with checked `u64` multiplication to block declared-size integer overflows/bombs, enforces strictly monotonic `first_chunk >= 1 && samples_per_chunk >= 1` inside `stsc`, and requires `stsc[0].first_chunk == 1` inside `extract_mp4_webcodecs_demux_index`. Every extracted sample range is checked against `end_off <= bytes.len() as u64`.
- **No-GPL Python Decoder Hardening (`decoder.py`, `M11-T17`):**
  - Blocks network/protocol schemes (`http:/`, `https:/`, `rtmp:/`, `rtsp:/`, `file:/`, `concat:`, `subfile:`, `pipe:`) tested via Hypothesis (`test_hypothesis_forbidden_video_uris_always_rejected`).
  - **BASTION Addition:** Rejects symlink paths (`path.is_symlink()`) prior to path resolution, invokes `ffprobe` via `shell=False` with sanitized minimal environment (`LC_ALL=C`), `-hide_banner -v error -protocol_whitelist file`, strict subprocess timeouts, and OpenCV oriented pixel bounds (`max_width`, `max_height`, `max_decoded_pixels_per_frame`). (Corrected initial invalid `-nostdin` flag on `ffprobe` immediately via full suite verification.)
