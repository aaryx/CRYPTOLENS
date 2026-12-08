# CRYPTOLENS Benchmark Metric Definitions (`M01-T09`)

## 1. Policy & Decision Metrics (Primary Endpoints)

1. **Misleading Verdict Rate (`MVR`)**:
   $$\text{MVR} = \frac{\text{FalseAuthenticity}(\text{accepted}) + \text{FalseTamperAccusation}(\text{accepted})}{N_{\text{accepted}}}$$
   where $N_{\text{accepted}} = N_{\text{total}} - N_{\text{abstained}}$ (and `Coverage` $= N_{\text{accepted}} / N_{\text{total}}$).
   - *FalseAuthenticity*: Emitting `VERIFIED_PROVENANCE` (or clean non-contested verdict) on manipulated (`T9`), Integrity-Clash (`T6`), broken-binding (`T5`), or untrusted/revoked (`C2PA-08/09`) assets.
   - *FalseTamperAccusation*: Emitting `INVALID_PROVENANCE`, `MANIPULATION_SUSPECTED`, or `SPATIAL_INTEGRITY_VIOLATION` on benign clean/compressed/cropped/stripped-unclaimed authentic assets (`T0`–`T4`). Note: `NO_PROVENANCE` on `T4` is **correct**, not a misleading verdict!
2. **Selective Risk & AURC**: Selective risk $R(c) = \text{MVR}$ at coverage $c \in (0, 1]$; Area Under Risk-Coverage Curve ($\text{AURC}$) integrated over sorted abstention confidence (`Geifman2017Selective`).
3. **Masking / Critical Security Error Rate (`MCR`)**: Fraction of `T5`/`T6` Integrity-Clash or broken-cryptographic-binding cases where a policy omits `INVALID_PROVENANCE` / `CONFLICTING_EVIDENCE` / `SPATIAL_INTEGRITY_VIOLATION`.

## 2. Probabilistic & Detector Metrics (Never Computed on Binary Policy Labels)

- **Calibration (`ECE` & Brier Score)**: Computed **strictly** on probabilistic detector outputs (`PASSIVE_FORENSIC_PREDICTION`, `WATERMARK_OUTPUT`, and scalar baseline **D**) using 15 equal-width bins. **Prohibited on non-probabilistic policy summary labels.**
- **Image Detection**: `AUROC`, `AUPRC`, and `FPR` at fixed operating threshold (plus `TPR @ FPR = 1e-3` / `1e-4` for watermarks).
- **Pixel Localization**: `Pixel F1` and `IoU` evaluated exclusively at frozen calibration thresholds (`IMDL-BenCo` fixed protocol; zero per-image oracle tuning).
- **Watermark Metrics**: Bit Error Rate (`BER`) and payload match rate at fixed empirical FPR.

## 3. Systems & Privacy Metrics

- **Latency (`p50`, `p95` ms)**, **Peak RAM (MiB)**, **Artifact Footprint (MB)**, and **Unexpected Outbound Network Count** (target `= 0` in `offline_strict`).
