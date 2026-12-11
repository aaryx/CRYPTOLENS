# CRYPTOLENS — MISSION 06 BRIEF (Proposed)
## Powered Cross-Dataset Empirical Benchmark, Hybrid Ablation Study & Lightweight Permissive Forensic Evaluation

**Prepared After:** Mission 05: SPECTRA  
**Scope:** Authorized research planning brief only; execution requires explicit user authorization per Rule 20.

---

## 1. Strategic Research Transition

Mission 05 completed the full four-signal CRYPTOLENS architecture (`C2PA` + `Spatial Merkle` + `TrustMark Q Watermark` + `Passive Forensics`), demonstrating both:
1. High localized spatial sensitivity from learned models (`TruFor` Pixel F1 `0.8004`, `SAFIRE` Pixel AUPRC `0.8903` on the 100-asset source-disjoint dev/pilot corpus), AND
2. Persistent benign-edit false positives (`16.7%..41.7%` Benign-Edit FPR) plus affine rotation sensitivity (`rotate_5deg` authentic TruFor score `0.816`) and smooth-blur evasion (`-0.098` delta), confirming why passive forensics MUST remain typed, uncertain, and subordinate to authenticated provenance (`Rule 8`).

Because the Mission 05 corpus used `100` local assets across `16` sources (`skimage.data` + procedural ISP) purely for development calibration and pilot testing, **Mission 06** must execute the **preregistered, statistically powered `>= 150`-source cross-dataset empirical benchmark (`H1–H3`) and ablation study** BEFORE finalizing browser MV3 UI claims (`Mission 07`).

---

## 2. Primary Work Packages Proposed for Mission 06

1. **Powered Multi-Dataset Acquisition & Split-Strict Governance (`>= 150` Independent Sources)**:
   - Acquire license-checked samples from `COVERAGE` (research), `Columbia Uncompressed` (permissive/research), `CoCoGlide` (diffusion inpainting), and additional camera captures, strictly isolated from Mission 01–05 fixtures (`source_id` + perceptual-hash deduplication).
2. **Lightweight Permissive Localization Evaluation (`Mesorch` / `RelayFormer` vs `SAFIRE` vs `TruFor`)**:
   - Address `RSK-03` (`SAFIRE` `18.9s`–`74.0s`/img CPU latency and `388.7 MB` footprint) by converting & benchmarking compact Apache-2.0/MIT models (`Mesorch` / `RelayFormer`, `< 50 MB`) cleanly via zero-pickle SafeTensors/ONNX.
3. **Preregistered Hypotheses & Baseline Ablations (`H1`–`H3`)**:
   - Quantitatively test CRYPTOLENS's non-averaging paraconsistent four-signal reconciliation (`CF-01..CF-09`) against:
     - Naive scalar probability averaging (equal-weight / logistic stacking baseline),
     - Single-signal detectors (`C2PA-only`, `TruFor-only`, `Watermark-only`),
     - Adversarial attacks (stripped C2PA + localized splice, watermark transplantation, benign JPEG Q70 + crop, blur evasion).
4. **Interactive Hardware WebGPU & Compact WASM ONNX Exploration (`RSK-04`)**:
   - Validate real interactive Chromium WebGPU (`RTX 3050` adapter) vs `wasm` CPU execution parity on compact ONNX graphs (`<= 50 MB`).
5. **Reproducibility Packet & Publication Tables/Figures**:
   - Generate preregistered statistical significance tests (paired cluster-bootstrap / DeLong / McNemar with multiplicity control) for the scientific manuscript.

---

## 3. Hard Boundaries Carried Forward from Mission 05

- Keep `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` unsuppressed unless patched upstream in `c2pa-rs`.
- Never redistribute `trufor_research_v1.onnx` in OSS core / commercial packages (`RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE`).
- Never calibrate or tune thresholds using the powered `>= 150`-source evaluation test fold.
