# CRYPTOLENS Benchmark Preregistration (`M01-T09`)

- **Status**: **PRE-REGISTERED BEFORE MISSION 02 EMPIRICAL BENCHMARK RUNS**
- **Lead Investigator**: Aaryan Singh
- **Skills Applied**: `experimental-design`, `statistical-power`, `statistical-analysis`, `cryptolens-dataset-governance`, `cryptolens-reproducibility`

## 1. Research Questions & Falsifiable Hypotheses

- **RQ1**: Under adversarial and benign media transformations (`T0`–`T10`), does the CRYPTOLENS typed conflict-aware reconciliation policy with selective abstention (**Policy E**) reduce Misleading Verdict Rate (`MVR`) compared against standalone C2PA (**A**), standalone watermarking (**B**), standalone passive forensics (**C**), and calibrated scalar fusion (**D**) at `>= 80%` coverage?
- **H0₁ / H1₁**: `MVR(E) >= MVR(best_baseline)` vs. `MVR(E) < MVR(best_baseline)` by at least the pre-specified SESOI (`>= 0.05` absolute MVR reduction; target `>= 25%` relative reduction) with Holm-Bonferroni corrected `p < 0.01`.
- **H0₂ / H1₂**: Under Integrity Clash (`T6`) and broken-binding (`T5`) perturbations, scalar fusion (**D**) has `<=` critical security masking rate vs. (**E**) against `MCR(E) == 0 < MCR(D)`.
- **H0₃ / H1₃**: Temperature calibration + degradation abstention yields no improvement in `ECE` / `AURC` vs. raw passive logits on cross-dataset/recompressed splits.

## 2. Cohort & Baseline Structure

Evaluations keep input assumptions strictly separated across three cohorts:
- **Cohort C1 (Signed-Reference)**: Assets originating with valid/corrupted/stripped C2PA manifests (+ optional spatial Merkle references as separate ablation `E+Spatial`).
- **Cohort C2 (Prior-Watermarked)**: Assets embedded with permissive open watermarks (`TrustMark` license-cleared / `WAM` / `VideoSeal`) + matched unwatermarked negative controls.
- **Cohort C3 (Unauthenticated Wild)**: Authorized captures + research-licensed manipulation splits (`CASIA`, `Columbia`, `CoMoFoD`, `CocoGlide`) kept strictly separate from OSS binary distribution.

**Comparison Baselines**:
- **Baseline A**: C2PA-only (`c2pa-rs` validation state).
- **Baseline B**: Watermark-only (Cohort C2 only; `NOT_APPLICABLE` on C1/C3 without watermark embedding).
- **Baseline C**: Passive forensic-only (calibrated classical/ONNX detector).
- **Baseline D**: Calibrated scalar score fusion (`w_c2pa * s_c2pa + w_wm * s_wm + w_pas * s_pas` calibrated on dev split—included specifically to test score-dilution & Zadeh-paradox failure modes against Policy E).
- **Proposed E**: CRYPTOLENS Typed Paraconsistent Reconciliation Policy with Selective Abstention.

## 3. Pilot vs. Final-Test Separation & Stopping Rules

1. **Pilot Split (`datasets/pilot/`, 2026-12-08)**: Used exclusively for pipeline verification, threshold sanity checks, and covariance/ICC estimation; **excluded** from Mission 02 confirmatory hypothesis testing.
2. **Confirmatory Splits**: Deterministic hash grouping by `source_asset_id`: `60%` dev/calibration (thresholds & Platt/temperature scaling frozen here), `40%` locked held-out test evaluated **once** under preregistered scripts.
3. **Exclusion Criteria**: Corrupt unreadable seed files recorded prior to randomization; runtime parser rejections (`T10`) counted in safety metrics (`BOUNDED_REJECT`), never silently dropped from denominators.
