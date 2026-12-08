# CRYPTOLENS Benchmark Evaluation Methodology

## 1. Primary & Secondary Metrics

| Dimension | Metric | Exact Definition & Protocol Rule |
|---|---|---|
| **Decision Safety (Primary)** | **Misleading Verdict Rate (MVR)** | Fraction of non-abstained verdicts asserting `VERIFIED_AUTHENTIC` on manipulated/forged/compromised assets OR asserting `TAMPERED` on benign/authentic assets. |
| **Abstention & Selective Risk** | **AURC & Risk @ Coverage** | Area under Risk-Coverage curve (`Geifman2017Selective`) plus MVR evaluated at fixed coverage levels (`100%`, `90%`, `80%`) and explicit **Abstention Rate**. |
| **Image-Level Detection** | **FPR, FNR, AUROC** | Reported separately per cohort (`C1/C2/C3`) and per benign-edit stratum (`T1-T3`). |
| **Pixel-Level Localization** | **Pixel F1 & IoU** | Computed strictly using **pre-registered fixed/calibrated thresholds** (following `IMDL-BenCo` standardized protocol; per-image oracle F1 is prohibited as a headline metric). Stratified by tampered area (`<2%`, `2–10%`, `>10%`). |
| **Probability Calibration** | **ECE & Brier Score** | 15-bin Expected Calibration Error (`Guo2017Calibration`) and Brier score on held-out cross-dataset splits. |
| **Watermarking (Cohort C2)** | **BER & TPR @ Fixed FPR** | Bit Error Rate on surviving payloads + True Positive Rate evaluated at empirical `FPR = 1e-4` (and `1e-3`) on unwatermarked negative controls, paired with **PSNR / SSIM / LPIPS** quality impact. |
| **Systems & Browser Parity** | **`p50` / `p95` Latency & Peak RAM** | Warm-started execution time and peak RSS/VRAM; plus max absolute difference (`MAE`) and mask IoU between native CPU and browser WASM/WebGPU. |
| **Privacy Compliance** | **Outbound Network Violations** | Count of unexpected DNS lookups or HTTP/socket connections during offline default execution (must equal **0**). |

## 2. Reproducibility & Reporting Rules

- Every benchmark run emits a JSON manifest (`git_commit`, `seed`, `dataset_hashes`, `model_hashes`, `hardware_backend`, `raw_per_sample_predictions`).
- Raw per-sample outputs are preserved in `experiments/` so ROC/Risk-Coverage curves can be recomputed without re-running models.
- Missing, unsupported, or timed-out inputs are logged explicitly as `ERROR`/`TIMEOUT`—never dropped from denominators.
