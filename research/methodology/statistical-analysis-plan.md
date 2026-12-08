# CRYPTOLENS Statistical Analysis Plan (`M01-T09`)

1. **Experimental Unit & Clustering**: Multiple derived transforms (`T1`..`T9`) of the same source image are **correlated**, NOT independent observations. All cluster-level tests treat `source_asset_id` as the independent unit (`cluster bootstrap` over `source_asset_id` with `B = 10,000` resamples for 95% BCa/percentile CIs).
2. **Paired Hypothesis Tests**:
   - At matched coverage (or full 100% coverage for `MCR`), compare Policy **E** vs. each baseline (**A, B, C, D**) using cluster-adjusted paired differences (block-bootstrap difference CI + cluster-level Wilcoxon signed-rank / McNemar on primary unit per cohort).
3. **Multiplicity Control**: Four planned primary comparisons (`E vs A`, `E vs B`, `E vs C`, `E vs D`) controlled via **Holm–Bonferroni** step-down at family-wise $\alpha = 0.01$ (first-step threshold $\alpha_1 = 0.0025$).
4. **Missing / Failed / Abstained Data Handling**:
   - Abstained cases affect **Coverage** explicitly and are reported alongside `MVR` (never hidden by reporting `MVR` without `Coverage`).
   - Timed-out or rejected malformed inputs (`T10`) are reported in operational reliability counts and never excluded from overall run denominators.
5. **Power & Sensitivity**: See `experiments/statistical-power/power_summary.json` for a priori sample-size requirements across SESOI `0.05`–`0.15` and `ICC` `0.0`–`0.4`.
