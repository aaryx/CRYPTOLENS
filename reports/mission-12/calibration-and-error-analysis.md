# CRYPTOLENS — Calibration & Complete Error-Analysis Taxonomy (`M12-T20`, `M12-T21`)

- **Skills Applied:** `statistical-analysis`, `cryptolens-tamper-localization`, `cryptolens-research-integrity`
- **Artifact Source:** [`experiments/mission-12/m12_sealed_reanalysis.json`](../../experiments/mission-12/m12_sealed_reanalysis.json) (`1,020` M07 primary natural items + `TruFor` stratified calibration runs).

## 1. Complete Error Taxonomy on `cryptolens_v2_nexus_abstain` (`N = 1,020`)

1. **Five Residual Major Violations (`5 / 1,020 = 0.00490`):**
   - `m07_src_049_S5`, `m07_src_076_S5`, `m07_src_133_S5` (`malformed_corrupt_jumbf`): Fixed-offset byte zeroing in `APP11` erased the `c2pa` JUMBF box header on these 3 assets, turning corrupted JUMBF into missing JUMBF (`ABSENT`); `076_S5` returned `ABSTAIN` (`non_abst_error = false`, penalized in full MVR) while `049_S5` and `133_S5` fell back to `LOW_ANOMALY_NO_PROVENANCE`.
   - `m07_src_095_S4`, `m07_src_164_S4` (`adversarial_c2pa_vs_ai_wm_cf01`): On `2/170` natural assets (`S4`), high local image texture attenuated `TrustMark Q` logit margins below the frozen `5.794` threshold, so `CF-01` did not fire and C2PA trust prevailed (`VERIFIED_PROVENANCE`).
2. **All `38` Covered Selective Errors (`SELECTIVE_RISK_COVERED = 38 / 945 = 0.04021`):**
   - **`34 / 38` (`89.5%`) in `S3` (`LOW_ANOMALY_NO_PROVENANCE`):** Stripped, blurred/recompressed manipulations lacking C2PA/Spatial/Watermark where classical passive heuristics stayed below threshold (expected physical bound of no-reference classical detection under smoothing).
   - **`2 / 38` in `S5` + `2 / 38` in `S4`:** Correspond strictly to the 4 covered residual Major Violations above.
   - **`0 / 38` Benign False Positives (`FPR_BENIGN_COVERED = 0.0000`, `0/170` clusters).**
3. **`75` Abstained Decisions (`7.35%` of `1,020`):**
   - `58` in `S5` (`malformed/corrupt/tiny <= 32px` refusal) + `17` in `S2` (degraded unsigned `S2` inputs) — zero (`0`) hard violations masked (`m07_src_076_S5` penalized only because fixed-offset byte zeroing removed JUMBF signature visibility altogether).
4. **`59` Strict `CF-05` Prefix Misses (`CONFLICT_DET_RATE = 0.7401`):**
   - Occurred strictly in `S4` (`59/59`), where `reconcile_v2` terminated on `SPATIAL_INTEGRITY_VIOLATION` + `CF-04` + `CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH` rather than emitting an exact `CF-05*` rule prefix.

## 2. Passive Neural Calibration Summary (Natural vs. Procedural ISP Domain Shift)

| Stratum & Model (`M07-T13`) | Raw Image AUROC | Calibrated Image AUROC | Raw ECE | M06 Frozen Cal ECE | Raw Brier | M06 Cal Brier | Authentic FPR @ `0.61` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`Natural CC0` (`N=40`, `TruFor`)** | `0.9175` | `0.9175` | **`0.0777`** | `0.1247` | **`0.1039`** | `0.1186` | **`0.0000`** (`0/20`) |
| **`Procedural ISP` (`N=20`, `TruFor`)** | `0.5800` | `0.6100` | `0.4325` | `0.3972` | `0.3912` | `0.3539` | **`0.8000`** (`8/10`) |

- **Empirical Takeaway:** Post-hoc temperature scaling fitted over mixed M05 imagery (`frozen_calibration_m06_v2`) slightly *softened* (increased) calibration error on natural `CC0` photography (`0.0777 -> 0.1247`) while remaining unable to rescue procedural ISP OOD collapse (`80%` authentic FPR), motivating Mission 12's independent external `CocoGlide` check (`M12-T16`).
