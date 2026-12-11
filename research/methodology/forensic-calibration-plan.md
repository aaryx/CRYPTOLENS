# Forensic Calibration and Selective Prediction Protocol (`M05-T10`)

**Version:** `1.0.0`  
**Methodology Skills:** `experimental-design`, `statistical-analysis`, `cryptolens-tamper-localization`, `cryptolens-reproducibility`  
**Split Governance Reference:** `datasets/forensics/manifest.json` (`calibration` n=50 vs disjoint `pilot_eval` n=50; 0 shared sources, 0 shared hashes)

---

## 1. Strict Split Separation (No Data Leakage)

1. **Calibration Split ONLY (`split == "calibration"`, 50 assets, 6 source clusters `fsrc_00..fsrc_05`)**:
   - All temperature/Platt logistic calibration (`score_cal = sigmoid(a * raw_score + b)`), operating image-level decision threshold `tau_img`, pixel threshold `tau_px`, reliability floor `rel_floor`, and selective rejection band `[tau_low, tau_high]` MUST be fit strictly on `calibration` assets excluding `fully_synthetic` from pixel-mask fitting (per `M05-T04`: whole-image synthetic media has `mask_file = None`).
   - Parameters are written to a **frozen immutable JSON artifact** (`experiments/forensics-benchmark/frozen_calibration_v1.json`) BEFORE touching `pilot_eval`.
2. **Evaluation Split (`split == "pilot_eval"`, 50 assets, 6 disjoint source clusters `fsrc_06..fsrc_11`)**:
   - Evaluated **strictly one-shot** using the frozen calibration parameters from Step 1.
   - Thresholds are **NEVER tuned** per-image ("no oracle best-F1 per image") or retrospectively adjusted after inspecting `pilot_eval` scores!
3. **Separate Reporting for Whole-Image Synthetic Media (`fsrc_12..fsrc_15`, 12 assets)**:
   - Evaluated separately from partial local manipulation (`copy_move`, `splice`, `object_insert`, `object_remove`, `inpaint`), without fabricating pixel manipulation IoU ground-truth masks.

---

## 2. Prespecified Calibration Procedure (`M05-T10`)

For each evaluated detector (e.g. `TruFor`, `SAFIRE`, `ELA`, `NoiseResidual`, `JpegBlock`, `LocalFrequency`, `CopyMoveORB`):

1. **Image-Level Probability Calibration (Platt Scaling with L2 regularization)**:
   - Binary outcome: `y_img in {0 (authentic / benign_edit), 1 (locally manipulated)}`.
   - Predictor: continuous bounded scalar `s_raw in [0, 1]`.
   - Regularized logistic regression (`newton` or bounded gradient descent with deterministic seed & L2 `lambda = 1e-2` so small-n finite calibration cannot diverge to step-function infinity) fit strictly on non-synthetic `calibration` split (`n = 44`).
2. **Image-Level Threshold Selection**:
   - Select `tau_img` minimizing balanced error (`0.5 * FPR + 0.5 * FNR`, equivalent to Youden's `J = TPR - FPR` maximization) on `calibration` calibrated probabilities, bounded inside `[0.15, 0.85]` so degenerate single-class extremes are avoided.
   - Measure calibration ECE (10 equal-width bins over `[0, 1]`), Brier score, empirical FPR on `calibration` negatives, and selective abstention band around `tau_img` if coverage-risk improves.
3. **Pixel-Level Fixed Threshold Selection (`tau_px`)**:
   - Evaluated across valid pixels on positive manipulated calibration samples + false-positive control on authentic calibration pixels (`tau_px in {0.25, 0.35, 0.45, 0.50, 0.60, 0.70}` maximizing pooled pixel F1 on `calibration` split while constraining mean authentic-pixel false alarm rate `<= 0.10`).
   - Note explicitly how pixel IoU/Dice handle authentic images (`y_mask == 0` everywhere): compute **image-level metrics** (`AUROC`, `AUPRC`, `Balanced Accuracy`, `F1`, `FPR`, `Brier`, `ECE`, `AURC`) across ALL evaluated non-synthetic images, and compute **pixel localization IoU / Pixel-F1 / Pixel-AUPRC** strictly over locally manipulated images carrying verified pixel masks, PLUS report **False-Positive Alarmed Area Fraction** on authentic + benign-edit controls!

---

## 3. Uncertainty Estimation (Cluster Bootstrap)

Because `50` assets in `pilot_eval` originate from `6` distinct source clusters (`fsrc_06..fsrc_11`), treating transformed derivatives as i.i.d. observations would understate variance (**pseudoreplication**, per `experimental-design`). We therefore compute **`B = 2000` source-cluster bootstrap** 95% confidence intervals (resampling the 6 `pilot_eval` source clusters with replacement and aggregating all member assets cleanly).

---

## 4. Selective Prediction & Risk-Coverage Curve (AURC)

Confidence margin for selective prediction:
- Where a learned pixel confidence head exists (`TruFor`), define effective confidence `c = min( |cal_score - 0.5| * 2.0, mean_reliability )` (or `mean_reliability * (1.0 - 4 * p * (1 - p))`? Simpler & monotone: `confidence = 2 * |p - 0.5| * reliability_factor`).
- Sweep coverage `k in {100%, 90%, 80%, 70%, 60%}` on highest-confidence predictions to compute **Area Under Risk-Coverage Curve (AURC)** and verify whether abstaining on low-confidence/low-reliability samples actually reduces selective error risk compared to 100% coverage.
