# CRYPTOLENS — Preregistration & Protocol Integrity Audit (`M07-T02`)

**Audit Date:** `2026-12-13` (Executed **prior** to Mission 07 corpus construction and any outcome inspection)  
**Primary Authority:** [`research/methodology/mission-07-frozen-evaluation-protocol.md`](file:///d:/Project/CRYPTOLENS/research/methodology/mission-07-frozen-evaluation-protocol.md) (`v1.0.0`) reconciled with Mission 01 preregistration (`v0.1.0`).

---

## 1. Audited Inconsistencies Between Mission 01 and Mission 06 Protocol Documents

### Finding A1 — `MVR` Endpoint Overloading (Covered vs. Full-Denominator Semantics)
- **Observation:**
  - Mission 01 [`metric-definitions.md`](file:///d:/Project/CRYPTOLENS/research/methodology/metric-definitions.md#L5-L9) defined **`MVR` ("Misleading Verdict Rate")** over the accepted denominator $N_{\text{accepted}} = N_{\text{total}} - N_{\text{abstained}}$.
  - Mission 06 [`run_hybrid_ablation_pilot.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/run_hybrid_ablation_pilot.py#L113-L172) and [`mission-07-frozen-evaluation-protocol.md`](file:///d:/Project/CRYPTOLENS/research/methodology/mission-07-frozen-evaluation-protocol.md#L27-L32) introduced **`MVR` ("Major Violation Rate")** over the *full* denominator $N_{\text{total}}$ (explicitly penalizing abstention on hard cryptographic/spatial failures), while naming the covered denominator error rate **`selective_risk`**.
- **Assessment:** These two endpoints are **distinct, non-interchangeable metrics**. Reporting both under the single string `MVR` causes serious peer-review ambiguity and risks conflating selective risk with hard-violation preservation.
- **Pre-Data Remediation:** Freeze distinct unambiguous metric keys (`MVR_MAJOR_FULL` vs `MVR_MISLEADING_COVERED` / `SELECTIVE_RISK_COVERED`) while preserving historical Mission 06 pilot values verbatim under their original M06 definition (`mvr=0.0000`, `selective_risk=0.0385`).

### Finding A2 — Family-Wise Error Rate (`alpha = 0.01` vs. `alpha = 0.05`) & Contrast Count (`m = 4` vs. `m = 5`)
- **Observation:**
  - M01 [`statistical-analysis-plan.md`](file:///d:/Project/CRYPTOLENS/research/methodology/statistical-analysis-plan.md#L6) specified Holm–Bonferroni over $m=4$ baseline contrasts at $\alpha_{\text{FWER}} = 0.01$ ($\alpha_1 = 0.0025$).
  - M06 [`mission-07-frozen-evaluation-protocol.md`](file:///d:/Project/CRYPTOLENS/research/methodology/mission-07-frozen-evaluation-protocol.md#L33-L45) & [`compute_m07_power.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/compute_m07_power.py#L44-L47) froze Holm–Bonferroni over $m=5$ confirmatory contrasts (H1–H3 primary + 2 key secondary endpoints) at $\alpha_{\text{FWER}} = 0.05$ ($\alpha_{\min} = 0.01$).
- **Pre-Data Remediation:** Retain M06's frozen Mission 07 rule ($\alpha_{\text{FWER}} = 0.05$, $m=5$, $\alpha_{\min}=0.01$) as the formal decision threshold, and **additionally report** exact unadjusted $p$-values so any reader can verify survival under M01's stricter $\alpha_1 = 0.0025$ threshold without hidden branching.

### Finding A3 — Ambiguity of `N >= 150–200` Source Clusters (Whole Experiment vs. Per-Cohort/Comparison)
- **Observation:**
  - M01 [`power_summary.json`](file:///d:/Project/CRYPTOLENS/experiments/statistical-power/power_summary.json#L7-L8) assumed **`150` source assets *per cohort* $\times 6$ variants (`900` obs/cohort)** when allowing $\text{DEFF}=3.0$ ($\text{ICC}=0.40$) for $\text{SESOI}=0.08$ at $\alpha_1=0.0025$.
  - M06 [`compute_m07_power.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/compute_m07_power.py#L12-L62) evaluated **`150`–`200` total independent source clusters** globally using paired McNemar (`n_clusters = 150` at $\alpha = 0.01$, yielding $0.8419$ power for $(p_{01}=0.01, p_{10}=0.11)$ — i.e., discordant difference $\Delta = 0.10$, `12` total discordant% if $p_{10}+p_{01}=0.12$). Note also `mission-07-frozen-evaluation-protocol.md` L17 stated MDE `0.124` for a two-proportion comparison while `compute_m07_power.py` L52 computed **`0.138`** at `p_base=0.05` and **`0.10`** McNemar discordant delta! (`M07-T03` explicitly audits both formulas!).
- **Pre-Data Remediation:** Clarify explicitly in `preregistration-deviations.json` **before** corpus collection:
  1. Treat each independent `source_cluster_id` as 1 independent experimental unit (`N >= 160`–`180` distinct source clusters total across matched paired comparisons, giving $N \ge 160$ paired cluster observations for H1/H3 and $N_{\text{benign}} \ge 100$–`160` cluster evaluations if benign transforms are paired per source cluster!). Even better: if every independent source cluster yields paired authentic/benign *and* manipulated/conflicting derivatives, **all `160`–`180` source clusters** participate in both H1, H2, and H3 at full cluster $N$, eliminating subgroup shrinkage!
  2. Never inflate effective sample size by counting multiple transforms of the same source image as independent observations; aggregate to cluster means/indicators or use cluster-aware block bootstrap / Rao-Scott clustered tests.
  3. Any sub-stratum (such as heavy CPU `SAFIRE` ONNX if computationally capped below $N=150$) MUST be labeled `[EXPLORATORY / UNDERPOWERED]` rather than merged silently into confirmatory p-values.

### Finding A4 — Rare-Event / Zero-Event Uncertainty Gap (M06 Follow-up P0 Fix)
- **Observation:** In M06 (`hybrid-benchmark-report.md`), `MVR = 0.0000` over `63` clusters produced a naive percentile bootstrap interval `[0.000, 0.000]`, which fails to communicate statistical upper uncertainty when $k=0$ events are observed.
- **Pre-Data Remediation:** Pre-specify **exact two-sided Clopper–Pearson $95\%$ CIs**, **one-sided Rule-of-Three / exact binomial $95\%$ upper bounds** ($1 - 0.05^{1/N_{\text{clusters}}}$) at cluster level, and **paired Newcombe/Wilson score intervals** whenever $0$ events occur in any cell.
