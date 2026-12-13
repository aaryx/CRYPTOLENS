# Independent Methodological & Security Peer Review (`Mission 09: CHRONOS`)

**Date:** 2026-12-13  

## 1. Strengths Verified
1. **Strict Cryptographic vs Semantic Boundaries (`Rules 6–9, 16`):** Clean separation between BMFF parsing (`inspect_bmff_bytes`), cryptographic C2PA validation (`verify_video_c2pa_bytes`), exact-frame experimental Merkle proofs (`cryptolens.temporal.merkle.v1`), and non-averaging qualitative video fusion (`calibrated_video_score: null`, `VCF-01`–`VCF-05`).
2. **Real Disjointness & Pre-Confirmatory `dev` Debugging:** Separating `N=6` procedural `dev` from `N=16` natural/scientific `skimage.data` clusters caught both CA `KeyUsage(key_cert_sign)` misconfiguration and `max_bridge_us` cut-pair fragmentation *before* sealing `confirmatory`.
3. **Browser & OS Hygiene:** Real HeadlessChrome 158 verified pure-Rust WASM BMFF/C2PA + bounded WebCodecs decode + clickable seek timeline with `0` external network requests and `0` XSS/innerHTML usage; isolated Python OS memory checks quantified Peak WS cleanly (`131.2–366.5 MiB` across 480p–1080p).

## 2. Explicit Scope Limitations & Critical Findings
1. **Confounder Sensitivity in Uncalibrated Video Forensics (`RQ3` Negative Value Preserved):** Confirmatory results show high statistical flagging on `benign_static_hold` (`0.9375`) and moderate alerts on `benign_exposure_fade` (`0.4375`) / `clean_signed_c2pa` (`0.3125` `VCF-01`). Future temporal detectors should incorporate camera motion/bitrate covariates before clinical/newsroom triage.
2. **Compact `<50 MB` Permissive Model Gap (`M09-T15`):** No suitable permissive off-the-shelf ONNX localizer exists `<50 MB`; `classical_ela_noise_v1` remains the safe default while `TruFor` remains nonprofit research-only.
3. **Synthetic Panning Corpus Scope:** The `N=16` confirmatory clusters represent controlled natural/scientific image pans encoded with `libx264`; real multi-scene edited smartphone/camera footage (`fMP4`, audio-visual desync) remains out-of-scope for v1.
4. **Open Security & HW Dependencies:** Inherited `RUSTSEC-2023-0071`/`2026-0543`/`2024-0370` stay unsuppressed; Linux `fuzz_bmff_parser` requires Ubuntu runner execution; discrete hardware WebGPU stays `BLOCKED / NOT_VERIFIED`.
