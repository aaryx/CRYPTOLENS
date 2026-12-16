# CRYPTOLENS — Matched-Coverage Evaluation & Confirmatory Ablations (`M12-T13`, `M12-T14`)

- **Skills Applied:** `cryptolens-evidence-fusion`, `statistical-analysis`, `cryptolens-reproducibility`
- **Source Data:** Locked `sealed_predictions_v1.jsonl` (`sha256:ce1337100509bbdab836ef60a11aa59a9f445bd87eb494f2a6bc955e3c0f0d5c`), [`experiments/mission-12/m12_sealed_reanalysis.json`](../../experiments/mission-12/m12_sealed_reanalysis.json), [`experiments/mission-07/results/confirmatory_ablation_results.json`](../../experiments/mission-07/results/confirmatory_ablation_results.json).
- **Primary Unit of Analysis:** $N = 170$ natural + public-domain source-disjoint clusters (`1,020` real-pixel items; `n = 945` identical covered slice across all 9 comparators).

## 1. Matched-Coverage (`n = 945` Same-Item Slice) vs. Full-Cohort MVR Comparison (`M12-T13`)

To eliminate any concern that selective abstention (`75/1,020 = 7.35%`) concealed hard cases on `cryptolens_v2_nexus_abstain`, we evaluated every baseline on the **exact identical `n = 945` non-abstained slice** where `v2` renders a covered decision:

| Method | Exact Same-Slice MVR (`n = 945`) | Cluster Boot 95% CI (Matched Slice) | Exact Same-Slice Error Rate | Full-Cohort `MVR_MAJOR_FULL` (`N = 1,020`) | Comparator Own Coverage |
|---|---:|---|---:|---:|---:|
| **`cryptolens_v2_nexus_abstain`** | **`0.0042`** (`4 / 945`) | **`[0.0010, 0.0085]`** | **`0.0402`** (`38 / 945`) | **`0.0049`** (`5 / 1,020`) | `0.9265` |
| `calibrated_crypto_gated_v2` *(fair comparator)* | `0.1185` (`112 / 945`) | `[0.1074, 0.1290]` | `0.1778` | `0.1108` | `0.9441` |
| `simple_rule_based_fusion` | `0.1185` | `[0.1073, 0.1291]` | `0.1185` | `0.1108` | `0.6520` |
| `spatial_only` | `0.1185` | `[0.1070, 0.1295]` | `0.0000` *(missing coverage gap)* | `0.1108` | `0.4725` |
| `watermark_only` | `0.1185` | `[0.1020, 0.1343]` | `0.0571` | `0.1108` | `0.7206` |
| `cryptolens_v1_reconcile` | `0.1958` | `[0.1720, 0.2187]` | `0.1693` | `0.1824` | `0.8912` |
| `c2pa_only` | `0.2984` | `[0.2672, 0.3288]` | `0.0593` | `0.2775` | `0.5000` |
| `calibrated_statistical_fusion` | `0.3587` | `[0.3404, 0.3788]` | `0.4021` | `0.3333` | `0.9186` |
| `passive_forensic_only` | `0.4127` | `[0.4000, 0.4256]` | `0.5238` | `0.3833` | `0.9441` |

- **Scientific Conclusion (`M12-T13`):** In post-hoc reanalysis of the existing sealed M07 cohort on the exact same `n = 945` non-abstained items (`4/945` vs `112/945`), `cryptolens_v2_nexus_abstain` reduces MVR from `0.1185` (best alternative comparators) down to **`0.0042` (`-96.4%` relative reduction)**, showing the improvement stems from multi-source conflict-aware reconciliation rather than hiding difficult instances behind `ABSTAIN`.

## 2. Seven-Component Ablation Attribution (`M12-T14`)
- **Critical MVR Drivers ($p < 10^{-6}$):** Removing `C2PA` (`+0.1265` MVR, $p = 2.94 \times 10^{-39}$), `Watermark` (`+0.1059` MVR, $p = 6.16 \times 10^{-33}$), `Conflict Taxonomy` (`+0.1059` MVR + `+0.1793` benign FPR, $p = 6.16 \times 10^{-33}$), or `Spatial Proofs` (`+0.0324` MVR, $p = 4.77 \times 10^{-7}$).
- **Structural Safeguards With Zero Baseline Delta ($p = 1.0$, Preserved Honestly):** Removing `dependency_graph` (`OP-01` cycle/shared-anchor protection), `classical_passive` (on signed cohorts where C2PA/Spatial dominate), or `abstention` (`H3` null, `0.0382` vs `0.0402` selective risk) caused `0.0000` change in `MVR_MAJOR_FULL` because their defensive roles target cyclic adapter dependencies, stripped wild edits, and tiny `< 64 px` refusal boundaries respectively.
