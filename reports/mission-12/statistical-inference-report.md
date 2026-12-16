# CRYPTOLENS — Cross-Mission Statistical Inference & Sensitivity Report (`M12-T19`, `M12-T22`)

- **Skills Applied:** `statistical-analysis`, `experimental-design`, `cryptolens-reproducibility`, `peer-review`
- **Multiplicity Rule:** Prespecified Holm–Bonferroni sequentially rejective control (`alpha_FWER = 0.05`) at independent source-cluster unit (`N = 170` natural image clusters, `N = 16` M09 video clusters, `N = 12` M12 moving CC0 video clusters), paired with Newcombe paired difference 95% CIs, exact Clopper–Pearson rare-event bounds, and cluster-aware bootstrap (`B = 2,000`–`5,000`).

## 1. Confirmatory Family Tests & Sensitivity Outcomes

| Family / Endpoint | Unit ($N$) | Observed Effect (`NEXUS v2 / CHRONOS` vs. Comparator) | Exact Raw $p$ | Holm Adj. $p$ | Cluster / Newcombe 95% Interval | Conclusion |
|---|---:|---|---:|---:|---|---|
| **M07 `H1a` (MVR Full)** | `170` clusters | `0.0049` (`5/1,020`) vs `0.3333` (`340/1,020`, `calibrated_statistical_fusion`, `(165,0)`) | `4.28e-50` | **`< 1e-30`** | Newcombe diff `+0.9706` `[0.9270, 0.9874]` | **Confirmed** |
| **M07 `H1b` (MVR Fair)** | `170` clusters | `0.0049` (`5/1,020`) vs `0.1108` (`113/1,020`, `calibrated_crypto_gated_v2`, `(108,0)`) | `6.16e-33` | **`< 1e-30`** | Newcombe diff `+0.6353` `[0.5566, 0.7020]` | **Confirmed** |
| **M12 Post-Hoc Matched Slice (Existing M07 Cohort)** | `945` matched items (`170` cl) | `0.0042` (`4/945`) vs `0.1185` (`112/945`, `calibrated_crypto_gated_v2` same items) | — | **`p < 1e-30`** *(post-hoc M07 slice)* | Cluster boot `[0.0010, 0.0085]` vs `[0.1074, 0.1290]` | **Confirmed (Not Abstention Artifact)** |
| **M07 `H2` (Benign FPR)** | `170` clusters | `0.0000` (`0/493` items, `0/170` cl) vs `0.1793` (`66/368` items, `33/170` cl, `simple_rule_based_fusion`) | `2.33e-10` | **`4.66e-10`** | Newcombe `+0.1941` `[0.1372, 0.2601]`; CP `<=0.0215` | **Confirmed** |
| **M07 `H3` (Selective Risk)** | `170` clusters | `0.0402` (`38/945`, `92.65%` cov) vs `0.0382` (`39/1,020` forced, `(1,0)`) | `1.0000` | **`1.0000`** | Newcombe `+0.0059` `[-0.0107, 0.0233]` | **NULL / Not Corroborated** |
| **M09 Video `RQ1` MVR** | `16` clusters | `0.0000` vs `0.4167` (`Missing=Fake`) / `0.0833` (`BlindTrust`) | `6.30e-05` | **`0.000252`** | Zero observed major violations (`192` clips) | **Confirmed (Static-Pan Stratum)** |
| **M09 Video `RQ2` tIoU** | `16` clusters | `0.3665` (`scene_aware`) vs `0.2709` (`uniform`) | `0.006364` | **`0.012728`** | `[0.3060, 0.4271]` vs `[0.2373, 0.3046]` | **Confirmed** |
| **M12-E3 Real Moving Video tIoU** | `12` clusters (`72` clips) | **`0.3107`** (`scene_aware`) vs **`0.1488`** (`uniform`) | `0.006836` | **`0.006836`** *(single paired contrast)* | Boot `[0.2091, 0.4331]` vs `[0.0873, 0.2113]` | **Confirmed Externally** |

## 2. Structural Sensitivity Synthesis (`M12-T22`)
1. **Stratum Isolation Sensitivity (`Natural` vs. `Procedural ISP`):** Pooling synthetic ISP imagery directly into natural benchmarks severely inflates passive false positives (`0.0000 -> 0.8000` authentic `TruFor` FPR), whereas `cryptolens_v2_nexus_abstain` preserves `0.0000` MVR in both strata cleanly when cryptographic anchors exist (`CP [0.0000, 0.1684]` on `N=20`).
2. **Motion & Coverage Sensitivity (`M09` vs. `M12-E3`):** Transitioning from slow static-seed camera pans to true fast Wikimedia camera motion leaves `scene_aware` tIoU superiority intact (`2.09x`, $p = 0.00684$) while exposing `2/12` `VCF-01` misses under sparse `12.5%` sampling (`MVR = 0.0278`), underscoring the necessity of mandatory `VCF-05` partial-coverage warnings.
