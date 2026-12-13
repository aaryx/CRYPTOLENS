# Browser Video Worker, WebCodecs & Audit Timeline Report (`M09-T20`, `M09-T21`)

**Date:** 2026-12-13  
**WASM Crate:** [`experiments/wasm-c2pa-probe/`](../../experiments/wasm-c2pa-probe) (`--target web` & `--target nodejs`)  
**Browser UI & Worker:** [`web/`](../../web) (`web/src/{types_wasm.d.ts,protocol.ts,worker.ts,main.ts}`, `web/index.html`)  

## 1. Pure-Rust WASM Video Exports (`12` total endpoints)
Added four new `wasm-bindgen` endpoints compiled cleanly with `#![forbid(unsafe_code)]`:
- `inspect_video_bmff_in_wasm`
- `extract_mp4_webcodecs_index_in_wasm` (pure-Rust `avcC` + sample offset/PTS/duration demuxer)
- `verify_video_c2pa_in_wasm`
- `verify_temporal_commitment_in_wasm`

Node WASM (`pkg-node`) exact parity verified in `tests/test_m09_video_c2pa_and_bmff.py` (`5/5` passed) against native `cryptolens-fixtures verify-video` across valid signed (`SUCCESSFULLY_VERIFIED`), unsigned (`PARTIALLY_VERIFIED`), and 2-hop edited ingredient MP4s.

## 2. Isolated Worker WebCodecs & HeadlessChrome Verification
Evaluated in real headless Chrome `158` (`web/scripts/run_browser_suite.mjs`) on `experiments/video-fixtures/sample_signed_research_160x120.mp4`:
- **External Network Requests:** `0` (`default-src 'self'; media-src 'self' blob:; object-src 'none'; connect-src 'self'`)
- **Console / Page Errors / XSS:** `0` console errors, `0` page errors, `xssTriggered: false` (all timeline DOM chips created via `createElement` + `textContent`; zero `innerHTML`)
- **Measured Browser Execution (`sample_signed_research_160x120.mp4`, `7,252 B`):**
  - WASM Init: `50.52 ms`
  - BMFF Inspection: `0.48 ms` (`avc1.64000a`, `6` samples)
  - C2PA BMFF Verification: `9.94 ms` (`bmff_hard_binding_valid: true`, `claim_signature_valid: true`, `primary_summary: "VERIFIED_PROVENANCE"`)
  - WebCodecs `VideoDecoder`: `webCodecsSupported: true`, `webCodecsUsed: true`, `decodedFramesCount: 6` in `5.96 ms` with strict backpressure (`decodeQueueSize <= 2`), B-frame PTS ordering preserved, and deterministic `try/finally { frame.close(); }` cleanup
  - Paraconsistent Reconciliation: `1.39 ms` (`decision: "VERIFIED_PROVENANCE"`)
  - Interactive UI Seek: Clicking rendered `#timelineContainer button.timeline-chip` cleanly updated `#statusLine` to `"Seeked timeline segment 0 (0.00s)."`
- **Hardware Telemetry Discipline:** Explicit `telemetryNote` preserves that WebCodecs decode success **never** implies verified hardware GPU acceleration or real-world authenticity.
