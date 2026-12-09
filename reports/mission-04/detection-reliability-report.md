# CRYPTOLENS Mission 04 — Watermark Detection Reliability & Calibration Report (`M04-T10`)

**Primary Skills:** `cryptolens-watermarking`, `statistical-analysis`, `experimental-design`, `cryptolens-reproducibility`

## 1. Separated Calibration vs. Held-Out Evaluation Results ([calibration_results.json](../../experiments/watermark-calibration/calibration_results.json))

| Cohort / Split | Samples ($N$) | Metric | Observed Value | 95% Clopper–Pearson CI | Logit Margin Range (`min / med / max`) |
|---|---|---|---|---|---|
| **Calibration Positives** (`seeds 1000..1011`) | `12` | Detection & Exact Locator | `12/12` (`1.0000`), `BER = 0.0` | `[0.7354, 1.0000]` | `10.939 / 11.580 / 11.865` |
| **Calibration Negatives** (`12` unwatermarked + `6` DCT-QIM) | `18` | Combined False Positives | `0/18` (`0.0000`) | `[0.0000, 0.1853]` | `0.062 / 0.139 / 0.649` |
| **Frozen Margin Threshold** | — | Midpoint margin gate | **`5.794`** (plus BCH parity + `ver==1, ns>=1`) | — | — |
| **Held-Out Positives** (`seeds 2000..2019`) | `20` | Detection & Exact Locator | **`20/20` (`1.0000`)**, `BER = 0.0` | `[0.8316, 1.0000]` | `10.885 / 11.454 / 11.828` |
| **Held-Out Unwatermarked Negatives** | `20` | False Positives | `0/20` (`0.0000`) | — | — |
| **Held-Out Cross-Algorithm Negatives** (`DCT-QIM`) | `10` | False Positives | `0/10` (`0.0000`) | — | — |
| **Held-Out Combined Negatives** | **`30`** | **Combined FPR** | **`0/30` (`0.0000`)** | **`[0.0000, 0.1157]`** | `0.039 / 0.116 / 0.360` |

## 2. Threshold Sensitivity & Statistical Resolution Caveat
- Clean TrustMark Q stego outputs exhibit a clean gap between negative logit margins (`<= 0.649` on calibration, `<= 0.360` on held-out) and clean positive logit margins (`>= 10.885`), enabling crisp rejection of unwatermarked and `DCT-QIM` cross-backend controls using the frozen **`5.794`** gate.
- Under strong distortions (`M04-T11`), `mean_abs_logit` drops and may fall below `5.794` or exceed BCH `t=5` correction before hitting decoder failure — trading slight recall under severe distortion against false-positive suppression.
- **Non-Overclaiming Mandate (`M04-T10`):** Because $N_{\text{neg}} = 30$ yields a 95% binomial upper bound of **`0.1157` (`11.57%`)**, these synthetic pilot counts **do not** establish sub-`1e-3` or `1e-4` false-positive rates in-the-wild. Larger natural-photo negative cohorts ($N \ge 30{,}000$) remain out of Mission 04 scope.
