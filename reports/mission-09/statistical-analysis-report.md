# Statistical Inference & Cluster-Level Power Report (`M09-T23`, `M09-T25`)

## 1. Unit-of-Analysis Hygiene
- Avoided pseudoreplication across `192` confirmatory derivative clips by aggregating every endpoint per independent source cluster ($N = 16$ distinct `skimage.data` images) before hypothesis testing.
- All comparisons between matched pairs (`CHRONOS` vs baselines; `scene_aware` vs `uniform` / `keyframe` at equal `B = 12` budget) used two-sided paired Wilcoxon signed-rank tests (`scipy.stats.wilcoxon`) controlled across the $m = 4$ confirmatory family via Holm–Bonferroni step-down adjustment ($\alpha = 0.05$).

## 2. Observed Confirmatory Statistics ($N = 16$ Clusters)
| Comparison | Mean Difference / Estimates | Raw $p$ | Holm-Adjusted $p$ | Conclusion ($\alpha = 0.05$) |
|---|---|---:|---:|---|
| `CHRONOS` MVR vs `Missing=Fake` | `0.00000` vs `0.41667` | `0.000063` | **`0.000252`** | Reject $H_0$ (`CHRONOS` lower MVR) |
| `CHRONOS` MVR vs `C2PA BlindTrust` | `0.00000` vs `0.08333` | `0.000063` | **`0.000252`** | Reject $H_0$ (`CHRONOS` catches `VCF-01`) |
| `scene_aware` vs `uniform` tIoU | `0.36652` vs `0.27092` | `0.006364` | **`0.012728`** | Reject $H_0$ (`scene_aware` higher tIoU) |
| `scene_aware` vs `keyframe` tIoU | `0.36652` vs `0.27010` | `0.015069` | **`0.015069`** | Reject $H_0$ (`scene_aware` higher tIoU) |
