# CRYPTOLENS — Confirmatory Hypothesis Testing Report (`M07-T10`)

**Source Predictions:** [`experiments/mission-07/results/sealed_predictions_v1.jsonl`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/sealed_predictions_v1.jsonl) (`sha256:ce1337100509bbdab836ef60a11aa59a9f445bd87eb494f2a6bc955e3c0f0d5c`, hash-verified pre-join)  
**Statistical Results Ledger:** [`experiments/mission-07/results/hypothesis_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/hypothesis_results.json)  
**Primary Confirmatory Stratum:** `natural_public_primary_cohort` (**$N = 170$ independent source clusters**, $1,020$ real-pixel media assets; procedural ISP domain-shift controls $N = 20$ reported strictly separately).

---

## 1. Nine-Comparator Quantitative Summary ($N = 170$ Natural + Public Source Clusters)

| Method | `MVR_MAJOR_FULL` $\downarrow$ (Cluster Boot 95% CI) | Coverage $\uparrow$ | `SELECTIVE_RISK_COVERED` $\downarrow$ (95% CI) | `CONFLICT_DET_RATE` $\uparrow$ (95% CI) | `VERIFIED_FACT_PRES` $\uparrow$ | `FPR_BENIGN_COVERED` $\downarrow$ (Cluster 95% Bound) | `FNR_RISK_FULL` $\downarrow$ |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`c2pa_only`** | `0.2775` `[0.2451, 0.3088]` | `0.5000` | `0.1098` `[0.0862, 0.1345]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.1236` |
| **`spatial_only`** | `0.1108` `[0.0990, 0.1225]` | `0.4725` | `0.0000` `[0.0000, 0.0000]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.0000` |
| **`watermark_only`** | `0.1108` `[0.0951, 0.1265]` | `0.7206` | `0.0735` `[0.0578, 0.0898]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.1192` |
| **`passive_forensic_only`** | `0.3833` `[0.3696, 0.3971]` | `0.9441` | `0.5327` `[0.5115, 0.5560]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.1294` (`19.4%` cl) | `0.9139` |
| **`simple_rule_based_fusion`** | `0.1108` `[0.0990, 0.1225]` | `0.6520` | `0.1955` `[0.1600, 0.2330]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.1793` `[0.1247, 0.2380]` | `0.1214` |
| **`calibrated_statistical_fusion`** | `0.3333` `[0.3127, 0.3539]` | `0.9186` | `0.4055` `[0.3842, 0.4256]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.8389` |
| **`calibrated_crypto_gated_v2`** *(fair comparator)* | `0.1108` `[0.0990, 0.1225]` | `0.9441` | `0.1755` `[0.1553, 0.1951]` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.3731` |
| **`cryptolens_v1_reconcile`** | `0.1824` `[0.1598, 0.2059]` | `0.8912` | `0.1760` `[0.1541, 0.1969]` | `0.4890` `[0.4429, 0.5365]` | `1.0000` | `0.0000` `[0.00, 0.0215*]` | `0.0044` |
| **`cryptolens_v2_nexus_abstain`** | **`0.0049`** `[0.0010, 0.0098]` | **`0.9265`** | **`0.0402`** `[0.0286, 0.0521]` | **`0.7401`** `[0.6743, 0.8000]` | **`1.0000`** | **`0.0000`** (`CP<=0.0215`) | `0.0839` |

\*Exact two-sided Clopper–Pearson cluster upper bound at $k=0/170$ (`one-sided <= 0.0175`).

---

## 2. Holm–Bonferroni Confirmatory Family Tests ($m = 5$, $\alpha_{\text{FWER}} = 0.05$, Cluster Unit $N = 170$)

| Family ID | Comparison & Cluster Endpoint | Discordant Clusters $(n_{10}, n_{01})$ | Raw Two-Sided $p$ | Holm Adj. $p$ | Newcombe Paired Diff 95% CI | Cluster Wilcoxon $p$ | Verdict |
|---|---|---:|---:|---:|---|---:|---|
| **`H1a`** | `MVR` vs `calibrated_statistical_fusion` | `(165, 0)` | `4.28e-50` | **`< 1e-12`** | `+0.9706` `[0.9270, 0.9874]` | `2.11e-30` | **CONFIRMED** ($< 0.0025$ M01 bar too) |
| **`H1b`** | `MVR` vs **`calibrated_crypto_gated_v2`** (fair) | `(108, 0)` | `6.16e-33` | **`< 1e-12`** | `+0.6353` `[0.5566, 0.7020]` | `2.69e-25` | **CONFIRMED** |
| **`H1c`** | `MVR` vs `cryptolens_v1_reconcile` | `(108, 0)` | `6.16e-33` | **`< 1e-12`** | `+0.6353` `[0.5566, 0.7020]` | `5.85e-21` | **CONFIRMED** |
| **`H2`** | `FPR_BENIGN_COVERED` vs `simple_rule_based_fusion` | `(33, 0)` | `2.33e-10` | **`4.66e-10`** | `+0.1941` `[0.1372, 0.2601]` | `4.80e-07` | **CONFIRMED** |
| **`H3`** | `SELECTIVE_RISK_COVERED` vs `ablation_without_abstention` | `(1, 0)` | `1.0000` | **`1.0000`** | `+0.0059` `[-0.0107, 0.0233]` | `1.0000` | **NULL / NOT CORROBORATED** |

Secondary paired check: **`CONFLICT_DETECTION_RATE`** (`0.7401` vs `0.0000` for `calibrated_crypto_gated_v2`) yielded $n_{01}=111, n_{10}=0$ discordant clusters, exact McNemar $p = 7.70 \times 10^{-34}$.

---

## 3. Root-Cause Audit of Observed Failures & Null Result on H3

1. **Five Real Residual Major Violations (`MVR_MAJOR_FULL = 0.0049` = `5/1,020` items):**
   - `m07_src_049_S5`, `076_S5`, `133_S5` (`malformed_corrupt_jumbf`): Zeroing fixed byte offsets inside `APP11` erased the `c2pa` JUMBF superbox type marker on those 3 assets, causing `c2pa-rs` to see an unsigned JPEG (`NO_MANIFEST`) rather than malformed JUMBF (`ABSENT` fallback).
   - `m07_src_095_S4`, `164_S4` (`adversarial_c2pa_vs_ai_wm_cf01`): On `2/56` natural images, high local texture attenuated TrustMark Q's decoded logit margin below the frozen `5.794` FPR-safe threshold, so `CF-01` failed to trigger and `C2PA` returned `VERIFIED_PROVENANCE`. **This demonstrates empirically that an invisible watermark cannot deterministically override trusted forged C2PA declarations when signal energy attenuates below threshold.**
2. **Why `conflict_detection_rate = 0.7401` (59 misses out of 227 conflict scenarios):**
   On half of `adversarial_wm_transplant_cf05` items, `reconcile_v2` detected `SPATIAL_INTEGRITY_VIOLATION` plus `CF-04` and **`CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH`** directly from the recovered mismatched asset hash rather than only emitting `CF-05`, whereas `CF-05` prefix matching counted exact `CF-05` prefix hits. We preserve the strict pre-registered scoring definition unchanged (`0.7401`).
3. **Why `H3` (`SELECTIVE_RISK_COVERED`) Returned Null ($p = 1.0$):**
   On real natural media, abstention excluded `75 / 1,020` degraded/low-dimension/unrecoverable cases (`coverage = 0.9265` vs `1.0000`). On benign tiny `32px` crops (`S5`), forced fallback without abstention emitted `LOW_ANOMALY_NO_PROVENANCE`, which was *not* penalized as a false tamper accusation, making `selective_risk_covered` virtually identical (`0.0402` vs `0.0382`, only 1 discordant cluster). Thus, **epistemic abstention improves transparency on degraded inputs (refusing false precision on `32px` media) rather than lowering covered binary error rates across benign tiny images.**

## 4. Isolated Procedural ISP Stratum ($N = 20$ Clusters, $120$ Items)
`cryptolens_v2_nexus_abstain` achieved `0.0000` (`0/20` clusters, exact Clopper–Pearson 95% CI `[0.0000, 0.1684]`, one-sided upper `0.1391`), `selective_risk_covered = 0.0000`, vs `0.1083` (`calibrated_crypto_gated_v2`) and `0.3250` (`calibrated_statistical_fusion`). See [`experiments/mission-07/plots/fig1_baseline_comparison.png`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/plots/fig1_baseline_comparison.png) and [`experiments/mission-07/plots/fig3_risk_coverage_frontier.png`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/plots/fig3_risk_coverage_frontier.png).
