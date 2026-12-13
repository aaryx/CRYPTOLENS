# Mission 08 Handover Brief — Compact Permissive Localization, Browser Execution & Manuscript Integration

**Starting Baseline:** CRYPTOLENS Mission 07 (`VERITAS`) validated across **`190` independent source clusters** (`170` natural/public + `20` procedural ISP controls), `N = 1,140` real-pixel evaluations + `300`-image adversarial robustness sweep + stratified `TruFor`/`SAFIRE` ONNX pixel localization.

---

## 1. Priority Gaps Surfaced by Mission 07

1. **Compact Apache-2.0 / MIT Localization Model (`RR-M07-06`):** `SAFIRE` requires **`3.17–4.30 GB` OS Peak Working Set** and `22–31 s/img` on CPU, while high-accuracy `TruFor` (`0.7979` F1, `3.98 s`) is non-commercial (`[RESEARCH-ONLY]`). Mission 08 should identify or distill a `< 50 MB` permissive ONNX localization backbone with sliding-window tiling (fixing the `2048px` center-crop blind spot observed on `tampered1.png`, `RR-M07-05`).
2. **Crop-Resilient Soft-Binding Recovery (`RR-M07-02`):** `TrustMark Q` dropped to `30%` at `75%` crop and `0%` at `50%` crop on natural photography, and attenuated below threshold `5.794` on `2/56` textured `CF-01` assets (`RR-M07-01`). Mission 08 should investigate tiled/localized permissive watermarking paired with C2PA soft-binding validation.
3. **Natural-Only Forensic Calibration Update (`RR-M07-04`):** Freeze a dedicated natural-camera passive calibrator strictly from M05/M06 natural subsets without synthetic procedural ISP training samples so calibration preserves (`<= 0.0777`) ECE.
4. **Browser MV3 / Video BMFF & Manuscript Integration:** Package Rust/WASM verification into a prototype Chrome MV3 extension alongside interactive hardware WebGPU verification (`cryptolens-wasm-webgpu`), and integrate Mission 07 confirmatory tables (`H1`/`H2` confirmed, `H3` null, Clopper–Pearson rare-event bounds) into the CRYPTOLENS research manuscript (`scientific-writing`).
