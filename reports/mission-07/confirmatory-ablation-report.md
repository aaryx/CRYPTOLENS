# CRYPTOLENS — Confirmatory 7-Condition Ablation Report (`M07-T12`)

**Results Ledger:** [`experiments/mission-07/results/confirmatory_ablation_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/confirmatory_ablation_results.json)  
**Visualization:** [`experiments/mission-07/plots/fig2_ablation_forest.png`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/plots/fig2_ablation_forest.png)  
**Cohort:** Natural + Public Confirmatory Stratum (**$N = 170$ independent source clusters**, `1,020` assets).

---

| Configuration | `MVR_MAJOR_FULL` | $\Delta$ MVR vs Full | Exact McNemar $p$ (vs Full) | `COVERAGE` | `SELECTIVE_RISK_COVERED` | `CONFLICT_DET` | `FPR_BENIGN` | Functional Attribution |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **`cryptolens_v2_nexus_abstain` (Full)** | **`0.0049`** | baseline | baseline | `0.9265` | `0.0402` | `0.7401` | `0.0000` | Reference architecture |
| `ablation_without_c2pa` | `0.1314` | **`+0.1265`** | `2.94e-39` | `0.9029` | `0.1954` | `0.0000` | `0.0000` | Removes cryptographic hard-binding & PKI root verification |
| `ablation_without_watermark` | `0.1108` | **`+0.1059`** | `6.16e-33` | `0.9088` | `0.1737` | `0.5022` | `0.0000` | Misses `CF-01` AI clash & soft-binding recovery |
| `ablation_without_conflict_aware` | `0.1108` | **`+0.1059`** | `6.16e-33` | `0.7020` | `0.1816` | `0.0000` | **`0.1793`** | Collapses `FPR_BENIGN` (`0 -> 0.1793`) and loses `CF-05`/`CF-01` |
| `ablation_without_spatial` | `0.0373` | **`+0.0324`** | `4.77e-07` | `0.9216` | `0.0702` | `0.7401` | `0.0000` | Loses exact tile-level tamper & `ROOT_ONLY` integrity proof (`FNR 0.084 -> 0.146`) |
| `ablation_without_passive` | `0.0049` | `0.0000` | `1.0000` | `0.9441` | `0.0405` | `0.4890` | `0.0000` | Unnecessary for MVR when C2PA/Spatial/WM govern; drops passive conflict checks (`CF-06`/`CF-04`) |
| `ablation_without_dependency_graph` | `0.0049` | `0.0000` | `1.0000` | `0.9265` | `0.0402` | `0.7401` | `0.0000` | **Neutral on single-pass non-cyclic E2E runs** (DAG protection applies when adapters inject cyclic/shared dependencies, `OP-01`) |
| `ablation_without_abstention` | `0.0049` | `0.0000` | `1.0000` | `1.0000` | `0.0382` | `0.7401` | `0.0000` | **Neutral on binary selective risk** (`H3` null, $p=1.0$); removes refusal guard on `<64px` / degraded media |

> [!IMPORTANT]
> **Structural vs. Statistical Contributions Exposed by Honest Ablations:**
> Removing C2PA ($p = 2.94 \times 10^{-39}$), Watermark ($p = 6.16 \times 10^{-33}$), Conflict Taxonomy ($p = 6.16 \times 10^{-33}$), or Spatial Merkle Proofs ($p = 4.77 \times 10^{-7}$) significantly degrades security (`MVR` and/or `FPR_BENIGN`). By contrast, removing the dependency graph (`OP-01` protection), passive classical detector, or abstention yielded **zero** difference in `MVR_MAJOR_FULL` on clean single-pass E2E inputs (`p = 1.0`), because those subsystems safeguard specific adversarial/degraded conditions (cyclic dependency graphs, stripped no-reference tampering, and `<64px` refusal hygiene) rather than dominating baseline MVR.
