# CRYPTOLENS Watermark Calibration & Threshold Selection Plan (`M04-T10`)

## 1. Separation of Calibration vs. Held-Out Splits
- **Calibration Cohort (Thresholds Frozen Here):** `12` diverse synthetic watermarked assets (varying textures, frequencies, palettes; seeds `1000..1011`), `12` matched unwatermarked negative controls, plus `6` cross-algorithm negative controls carrying `ClassicalDctQimBackend` watermarks.
- **Held-Out Evaluation Cohort (Never Tuned On):** `20` watermarked assets (`seeds 2000..2019`), `20` unwatermarked negative controls, plus `10` cross-algorithm negative controls (`ClassicalDctQimBackend`).
- **Frozen Operating Gate:** Require both (1) `ecc_ok == True` with valid `protocol_version == 1` & `namespace_id >= 1`, AND (2) `mean_abs_logit >= threshold_frozen` calibrated on the calibration split to separate TrustMark signals from unwatermarked/cross-backend noise.

## 2. Statistical Resolution & Non-Overclaiming Policy
- Exact two-sided Clopper–Pearson 95% confidence intervals (`scipy.stats.beta.ppf`) are computed for empirical FPR and detection TPR.
- With $N_{\text{neg}} = 30$ unwatermarked + cross-algorithm held-out controls, observing `0` false positives produces an upper 95% confidence bound around $\approx 1 - 0.025^{1/30} \approx 11.6\%$; therefore CRYPTOLENS explicitly refuses to claim sub-`1e-3` or `1e-4` false-positive guarantees from this pilot cohort (`M04-T10` mandate).
