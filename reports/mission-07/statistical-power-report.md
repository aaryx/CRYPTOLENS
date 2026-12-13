# CRYPTOLENS — Statistical Power & Sample-Size Verification Report (`M07-T03`)

**Verification Date:** `2026-12-13` (Pre-Execution Confirmation)  
**Reproducibility Script:** [`experiments/mission-07/power-analysis/verify_power.py`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/power-analysis/verify_power.py)  
**Machine-Readable Results:** [`experiments/mission-07/power-analysis/power_verification.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/power-analysis/power_verification.json)  
**Power Curves:** [`experiments/mission-07/power-analysis/power_curves.png`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/power-analysis/power_curves.png)

---

## 1. Reproduction of Mission 06 Power Calculations (`compute_m07_power.py`)

We independently verified [`compute_m07_power.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/compute_m07_power.py) under both the normal-approximation paired McNemar formula and the **exact unconditional binomial–McNemar power** (integrating $M \sim \text{Binom}(N, p_{01}+p_{10})$ over exact two-sided McNemar rejection regions at Holm-Bonferroni corrected $\alpha = 0.01$ and stricter M01 $\alpha_1 = 0.0025$):

| Target Clusters ($N$) | Discordant Pair Rate ($p_{01}, p_{10}$) | Multiplicity Threshold ($\alpha$) | M06 Normal Approx. Power | Exact Conditional McNemar Power | Interpretation |
|---:|---|---|---:|---:|---|
| `150` | `(0.01, 0.11)` ($\Delta=0.10$) | `0.01` ($m=5$, M06) | **`0.8419`** (exactly reproduced) | **`0.8642`** | Meets $\ge 80\%$ confirmatory threshold |
| `180` | `(0.01, 0.11)` ($\Delta=0.10$) | `0.01` ($m=5$, M06) | **`0.9123`** | **`0.9375`** | Planned Mission 07 primary target (`+5%` attrition buffer) |
| `200` | `(0.01, 0.11)` ($\Delta=0.10$) | `0.01` ($m=5$, M06) | **`0.9422`** | **`0.9640`** | Upper target bound |
| `180` | `(0.01, 0.11)` ($\Delta=0.10$) | `0.0025` ($m=4, \text{FWER}=0.01$, M01) | **`0.8126`** | **`0.8522`** | Exceeds $80\%$ even under stricter M01 multiplicity |

### Discrepancy Audit vs. `compute_m07_power.py` & `run_power_analysis.py`
1. `mission-07-frozen-evaluation-protocol.md` cited minimum detectable `MVR` reduction `0.124` for a single binary proportion / approximate two-sample check, whereas `_two_prop_mde` in `compute_m07_power.py` yields **`0.138`** (`N=150`, $p_{\text{base}}=0.05$) for independent proportions vs. **`0.10`** discordant net shift (`p10 - p01 = 0.11 - 0.01`) under **paired cluster McNemar**. Because CRYPTOLENS runs *paired* baselines on identical source clusters, paired cluster-level inference is the mathematically appropriate estimator.
2. Within-cluster multi-variant designs ($m=6$ transforms per `source_cluster_id`) MUST NOT enter unadjusted paired `df = N * 6 - 1` tests. Counting 6 derivatives per cluster as independent samples inflates effective sample size by the design effect $\text{DEFF} = 1 + (m-1)\text{ICC}$ (`DEFF = 2.0` at $\text{ICC}=0.20$, `3.0` at $\text{ICC}=0.40$). All Mission 07 confirmatory inferences aggregate to the `source_cluster_id` unit (`1` independent observation per cluster) or resample entire clusters via paired cluster block-bootstrap.

---

## 2. Cluster-Level Sensitivity & Attrition Analysis ($\alpha = 0.01$)

Exact cluster-level McNemar power across discordant shifts $\Delta \in \{0.08, 0.10, 0.13\}$ (`1` paired indicator per independent source cluster, and $m=6$ within-cluster paired averaging across `ICC` $\in \{0.0, 0.2, 0.4\}$ including `25%` abstention + `5%` attrition):

| Source Clusters ($N$) | Discordant Shift ($\Delta = p_{10}-p_{01}$) | Exact Cluster-Level Power (1/cluster) | Paired Cluster-Mean MC Power ($m=6$, $\text{ICC}=0.2$) | Covered (`75%`) + Attrition (`5%`) Cluster MC Power |
|---:|---:|---:|---:|---:|
| `120` | `0.08` (`0.09 vs 0.01`) | `0.5187` (underpowered) | `1.0000` | `1.0000` |
| `150` | `0.08` (`0.09 vs 0.01`) | `0.6885` (underpowered at 1/cluster) | `1.0000` | `1.0000` |
| `160` | `0.10` (`0.11 vs 0.01`) | **`0.8944`** | `1.0000` | `1.0000` |
| `180` | `0.08` (`0.09 vs 0.01`) | **`0.8104`** | `1.0000` | `1.0000` |
| **`180`** *(Planned)* | **`0.10`** (`0.11 vs 0.01`) | **`0.9375`** | `1.0000` | `1.0000` |
| `200` | `0.08` (`0.09 vs 0.01`) | **`0.8672`** | `1.0000` | `1.0000` |

> [!NOTE]
> Selecting **$N = 180$ independent source clusters** achieves $\ge 81\%$ exact cluster-level binary McNemar power even for a smaller $\Delta = 0.08$ shift at $\alpha = 0.01$, and **`0.9375`** for the preregistered $\Delta = 0.10$ shift (`0.8522` even under M01's stricter $\alpha = 0.0025$). Any secondary neural sub-stratum (such as `SAFIRE` CPU-throttled runs if restricted below $N=150$ clusters) will be reported with explicit stratum power labels (`[EXPLORATORY]`) and never pooled into unstratified confirmatory p-values.
