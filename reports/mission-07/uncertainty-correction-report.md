# CRYPTOLENS — Rare-Event & Zero-Event Uncertainty Correction Report (`M07-T11`)

**Evaluation Basis:** Mission 06 Pilot (`k = 63` clusters) & Mission 07 Natural+Public Cohort (`N = 170` clusters, `1,020` items) + Procedural ISP Control Stratum (`N = 20` clusters, `120` items).

---

## 1. Zero-Event & Rare-Event Corrections Applied

| Context & Metric | Observed Count ($k / N$) | Naive Bootstrap 95% CI *(Misleading if 0)* | Exact Clopper–Pearson Two-Sided 95% CI | One-Sided 95% Upper Bound ($1 - 0.05^{1/N}$) | Rule of Three ($3/N$) |
|---|---:|---|---|---|---|
| **M06 Historical Pilot (`N = 63` clusters)**: `MVR` *(preserved)* | `0 / 63` (`0.0000`) | `[0.0000, 0.0000]` | **`[0.0000, 0.0569]`** | **`0.0464`** | `0.0476` |
| **M07 Natural+Public (`N = 170` clusters)**: `FPR_BENIGN_COVERED` (cluster any-FP) | **`0 / 170`** (`0.0000`) | `[0.0000, 0.0000]` | **`[0.0000, 0.0215]`** | **`0.0175`** | `0.0176` |
| **M07 Natural+Public (`N = 170` clusters)**: `MVR_MAJOR_FULL` (cluster any-violation) | **`5 / 170`** (`0.0294`) | Cluster-item rate `0.0049` `[0.0010, 0.0098]` | **`[0.0096, 0.0673]`** (cluster); `[0.0016, 0.0114]` (item `5/1020`) | `0.0608` (cluster one-sided) | — *(non-zero $k=5$)* |
| **M07 Procedural ISP (`N = 20` clusters)**: `MVR_MAJOR_FULL` | **`0 / 20`** (`0.0000`) | `[0.0000, 0.0000]` | **`[0.0000, 0.1684]`** | **`0.1391`** | `0.1500` |
| **M07 Procedural ISP (`N = 20` clusters)**: `FPR_BENIGN_COVERED` | **`0 / 20`** (`0.0000`) | `[0.0000, 0.0000]` | **`[0.0000, 0.1684]`** | **`0.1391`** | `0.1500` |

---

## 2. Paired Risk-Difference CIs (Newcombe Method 10 on Zero/Near-Zero Cells)

Using [`newcombe_paired_diff_ci`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/analysis/rare_event_stats.py#L63-L88) across $N = 170$ matched independent natural/public clusters:
- **`calibrated_statistical_fusion` vs `cryptolens_v2_nexus_abstain` (Cluster Any-Violation Rate):** $1.0000$ (`170/170`) vs $0.0294$ (`5/170`) $\implies \Delta = +0.9706$, Newcombe 95% CI **`[0.9270, 0.9874]`**.
- **`calibrated_crypto_gated_v2` vs `cryptolens_v2_nexus_abstain` (Cluster Any-Violation Rate):** $0.6647$ (`113/170`) vs $0.0294$ (`5/170`) $\implies \Delta = +0.6353$, Newcombe 95% CI **`[0.5566, 0.7020]`**.
- **`simple_rule_based_fusion` vs `cryptolens_v2_nexus_abstain` (Cluster Benign Any-FP Rate):** $0.1941$ (`33/170`) vs $0.0000$ (`0/170`) $\implies \Delta = +0.1941$, Newcombe 95% CI **`[0.1372, 0.2601]`**.

## 3. Interpretive Standard Enforced Across Mission 07
Zero observed false positives in `N=170` natural/public source clusters limits the true per-cluster false-accusation rate only up to `~1.75%`–`2.15%` (`95%` confidence), while `0/20` on the procedural ISP subset still permits up to `13.9%`–`16.8%` risk due to small $N$. Zero-event results never justify claiming zero population error.
