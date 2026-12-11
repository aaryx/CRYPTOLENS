# Calibration Remediation & Stratum Audit Report (`M06-T01`, `M06-T07`)

**Status:** `[VERIFIED]` — Based on freshly executed experiments on local calibrated ONNX models (`experiments/forensics-benchmark/run_m06_calibration_audit.py` and `experiments/forensics-benchmark/frozen_calibration_m06_v2.json`).

---

## 1. Root Cause of Mission 05 Calibration Shift (`0.1022 -> 0.1511` ECE)

1. **Metric & Fitting Pipeline Verification (`M06-T01`):** Independent inspection of `compute_ece_and_brier` and `fit_regularized_platt` in `src/cryptolens_ref/forensics/calibration.py` across `n=96` fresh TruFor ONNX runs confirmed the Mission 05 numbers were **not** caused by a metric bug or broken optimizer.
2. **True Improvement Over Uncalibrated Scores:** L2-regularized Platt scaling actually **improved** calibration vs raw TruFor output on *both* splits:
   - **Calibration split (`n=48`, 6 clusters):** ECE improved `0.1797 -> 0.0944` (LOO-Cluster-CV), Brier improved `0.2047 -> 0.2005`.
   - **One-shot `pilot_eval` split (`n=48`, 6 clusters):** ECE improved `0.2323 -> 0.1511`, Brier improved `0.2481 -> 0.2108`.
3. **Domain & Stratum Cause of Residual `0.1511` ECE:**
   - **Synthetic/Procedural Camera ISP Bias:** Authentic images from procedural rendered camera ISP sources yielded mean TruFor anomaly scores of **`0.7658`** (`calibration`) and **`0.8744`** (`pilot_eval`), whereas natural photography / public authentic baselines yielded **`0.3396`** (`calibration`) and **`0.1315`** (`pilot_eval`).
   - **Small-Cluster Variance (`k=6` clusters):** Across small held-out clusters, difficult textured edits (e.g., `fsrc_07_rocket` mean `0.294`) and clean high-separation clusters (`fsrc_09_motorcycle` AUROC `1.000`, mean `0.495`) pull empirical bin frequencies away from single-slope curves.

---

## 2. Strictly Isolated Leave-One-Source-Cluster-Out (LOO-Cluster-CV) Selection

All model comparison and selection were performed strictly inside `calibration` (`k=6` disjoint source clusters, zero held-out feedback):

| Method | LOO-CV ECE | LOO-CV Brier | LOO-CV AUROC | Beats Uncal. Brier? | Pilot Eval ECE (One-Shot) | Pilot Eval Brier (One-Shot) |
|---|---:|---:|---:|---|---:|---:|
| **Uncalibrated TruFor Raw** | `0.1797` | `0.2047` | `0.7741` | baseline | `0.2323` | `0.2481` |
| **Regularized Platt Linear** (`w=2.9663, b=-1.3521`) | `0.0944` | `0.2005` | `0.7241` | `True` | `0.1511` | `0.2108` |
| **Logit-Temperature Scaling** (`1/T=0.50, b=-0.05`) | `0.1126` | **`0.1952`** | `0.7574` | **`True`** | `0.1512` | `0.2114` |
| **Reliability-Shrunk Platt** ($\gamma=0.50$) | **`0.0816`** | `0.1982` | `0.7296` | **`True`** | **`0.1332`** | **`0.2078`** |

- **Frozen Selection Criterion:** `lowest_calibration_loo_source_cluster_brier_no_eval_leakage` selected **`logit_temperature`** (`inv_temp = 0.50`, `bias = -0.05`) in [`experiments/forensics-benchmark/frozen_calibration_m06_v2.json`](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/frozen_calibration_m06_v2.json) (`config_sha256: sha256:2ad5adb8a1dbd11c0dfc9cb078074ef92fa367caed6487df1814a4ee61a28ee8`).
- **Secondary Reliability Observation:** Pulling low-reliability TruFor pixels smoothly toward maximum entropy `0.5` (`reliability_shrunk_platt`, $\gamma=0.50$) lowered LOO-CV ECE to `0.0816` and generalized cleanly to held-out `pilot_eval` (`0.1332` ECE, `0.2078` Brier), confirming genuine physical signal in TruFor's reliability head.

---

## 3. Watermark Resolution Stratum Audit (`TrustMark Q`)

Using fixed operating threshold `5.794` (`FPR <= 1e-3`, never tuned on eval), 4 independent synthetic test images per resolution were watermarked and decoded:

| Image Stratum | $n$ | Detected at `>= 5.794` | Mean Logit Margin | Min Logit Margin | Policy Interpretation |
|---|---:|---:|---:|---:|---|
| **`256x256`** | 4 | **4 / 4** | `10.872` | `10.730` | Full detection inside native training scale. |
| **`384x384`** | 4 | **4 / 4** | `11.093` | `10.519` | Robust detection preserved. |
| **`512x512`** | 4 | **4 / 4** | `11.745` | `11.374` | Highest observed pilot margin. |
| **`1024x1024`** | 4 | **0 / 4** | `4.659` | `3.751` | **Resolution attenuation verified** (`mean < 5.794`); high-res inputs yield `ABSENT` / degraded notice rather than forged tampering claims. |

---

## 4. Scientific Guardrails Preserved

1. Procedural/synthetic-rendered images MUST NOT be pooled unlabelled with natural camera photographs during passive threshold benchmarking (`M07`).
2. `TrustMark Q` `>= 768 px` attenuation remains unadjusted post-hoc and is disclosed explicitly via evidence `limitations`.
