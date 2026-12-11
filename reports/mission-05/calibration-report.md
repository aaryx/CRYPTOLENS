# CRYPTOLENS Mission 05: Forensic Calibration & Selective Prediction Report

**Methodology Reference:** `research/methodology/forensic-calibration-plan.md`  
**Frozen Artifact:** [frozen_calibration_v1.json](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/frozen_calibration_v1.json)  
**Benchmark Script:** [run_forensics_benchmark.py](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/run_forensics_benchmark.py)

---

## 1. Split Separation & Leakage Guard Verification

All Platt logistic scaling parameters (`platt_coef`, `platt_intercept`), operating image-level thresholds (`image_threshold`), fixed pixel thresholds (`pixel_threshold`), and selective abstention bands (`abstain_band = [tau - 0.06, tau + 0.06]`) were fitted **strictly** on the `calibration` split (`n = 48` non-synthetic assets spanning `6` source clusters `fsrc_00..fsrc_05`; `n = 12` stratified assets across `2` source clusters for `safire_permissive`). `fit_calibration_on_split(...)` raises `ValueError` if any non-`calibration` asset reaches fitting, and `fully_synthetic` images were excluded from pixel-mask threshold fitting. Parameters were frozen into `frozen_calibration_v1.json` BEFORE evaluating `pilot_eval`.

---

## 2. Frozen Calibration Fits (`calibration` Split) vs Disjoint `pilot_eval` Calibration Quality

| Detector | `calibration` Samples (Clusters) | Platt `(a, b)` | Frozen `tau_img` | Frozen `tau_px` | Cal `ECE` -> Eval `ECE` | Cal `Brier` -> Eval `Brier` | Abstain Band |
|---|---|---|---|---|---|---|---|
| `trufor_research` | 48 (6) | `(2.966, -1.352)` | `0.76` | `0.70` | `0.1022 -> 0.1511` | `0.1922 -> 0.2108` | `[0.70, 0.82]` |
| `safire_permissive` | 12 (2) | `(1.448, -1.085)` | `0.47` | `0.70` | `0.0249 -> 0.1099` | `0.2480 -> 0.2532` | `[0.41, 0.53]` |
| `classical_ela` | 48 (6) | `(8.437, -1.093)` | `0.61` | `0.30` | `0.0867 -> 0.1207` | `0.2047 -> 0.2112` | `[0.55, 0.67]` |
| `classical_noise` | 48 (6) | `(2.456, -0.320)` | `0.58` | `0.30` | `0.1049 -> 0.1109` | `0.2202 -> 0.2073` | `[0.52, 0.64]` |
| `classical_jpeg_block` | 48 (6) | `(1.966, -0.471)` | `0.57` | `0.50` | `0.0148 -> 0.0760` | `0.2276 -> 0.2116` | `[0.51, 0.63]` |
| `classical_frequency` | 48 (6) | `(7.232, -1.909)` | `0.62` | `0.40` | `0.1381 -> 0.1604` | `0.1943 -> 0.1888` | `[0.56, 0.68]` |
| `classical_copymove_orb` | 48 (6) | `(1.433, 0.347)` | `0.59` | `0.30` | `0.0185 -> 0.0739` | `0.2278 -> 0.2422` | `[0.53, 0.65]` |

**Key Observation on Calibration Generalization:**
As expected when transferring from 6 source clusters to 6 completely unseen source clusters (`pilot_eval`), `ECE` worsens modestly out-of-sample (e.g., `TruFor` `0.1022 -> 0.1511`, `classical_ela` `0.0867 -> 0.1207`). Keeping `ECE` non-zero and reporting the held-out shift transparently avoids overclaiming probability calibration accuracy on small corpora.

---

## 3. Selective Prediction & Risk-Coverage Evaluation (`pilot_eval`)

Confidence ordering combined decision-boundary distance `2 * |p - 0.5|` with mean pixel reliability `mean(rel_map)` (learned `confidence_logits` head for TruFor; texture-support reliability for classical baselines).

| Detector | `AURC` (Lower = Better) | Risk @ `100%` Coverage | Risk @ `79%` Coverage | Risk @ `50%` Coverage | Monotonic Risk Reduction? |
|---|---|---|---|---|---|
| `trufor_research` | **`0.1520`** | `0.3333` | `0.2632` | `0.1667` | **Yes** (`-16.7 pp` risk at 50% cov) |
| `classical_frequency` | `0.1908` | `0.3333` | `0.2632` | `0.1250` | Yes |
| `classical_ela` | `0.1894` | `0.3750` | `0.2632` | `0.2083` | Yes |
| `classical_noise` | `0.2359` | `0.3542` | `0.3684` | `0.2500` | Partial |
| `classical_jpeg_block` | `0.2404` | `0.2708` | `0.2632` | `0.2917` | No (confidence poorly calibrated) |
| `classical_copymove_orb` | `0.4601` | `0.5625` | `0.5263` | `0.5000` | Weak (single manipulation family) |
| `safire_permissive` (`n=14`) | `0.5398` | `0.3571` | `0.4545` | `0.4286` | No (lacks learned reliability head) |

**Conclusion:** `TruFor` achieves the lowest `AURC` (`0.1520`), demonstrating that incorporating the learned `confidence_logits` reliability head improves selective abstention ranking compared to uncalibrated or heuristic-reliability models (`SAFIRE` without a confidence head showed non-monotonic risk across its `n=14` stratified subset).
