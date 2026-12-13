# Rare-Event & Zero-Event Statistical Inference Methodology (`M07-T11`, P0 Remediation)

**Status:** `[VERIFIED]` — Implemented cleanly in [`experiments/mission-07/analysis/rare_event_stats.py`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/analysis/rare_event_stats.py) and tested via property/unit suites.

---

## 1. Why Naive Percentile Bootstrap Fails on Zero-Event Cells (`[0.00, 0.00]`)

When a finite cohort of $N$ independent source clusters observes $k = 0$ violations ($\hat{p} = 0/N = 0$), **nonparametric percentile bootstrap** resamples with replacement from $\{0, 0, \dots, 0\}$. Every bootstrap replicate yields $\hat{p}^* = 0$, producing a degenerate confidence interval **`[0.0000, 0.0000]`** regardless of whether $N = 10$ or $N = 10,000$. Presenting `[0.00, 0.00]` creates the mathematically false impression of **zero uncertainty** or proven $0\%$ impossibility.

---

## 2. Prespecified Rare-Event Uncertainty Estimators

For every binary event indicator defined at the **independent `source_cluster_id` unit** ($N_{\text{clusters}}$):

1. **Exact Two-Sided Clopper–Pearson Binomial $95\%$ CI (`clopper_pearson_ci`):**
   - Lower bound: $0.0$ if $k = 0$, else $\text{Beta}^{-1}(0.025;\, k,\, N - k + 1)$.
   - Upper bound: $1.0$ if $k = N$, else $\text{Beta}^{-1}(0.975;\, k + 1,\, N - k)$.
   - Guarantees nominal $\ge 95\%$ coverage for all $(k, N)$ including boundary counts $k=0$ and $k=N$.
2. **Exact One-Sided $95\%$ Binomial Upper Bound & Rule-of-Three (`exact_zero_event_upper_bounds`):**
   - At $k = 0$, we reject true rate $p > p_{\text{upper}}$ at $\alpha = 0.05$ where $(1 - p_{\text{upper}})^N = 0.05$, i.e.:
     $$p_{\text{upper},95\%} = 1 - 0.05^{1/N} \approx \frac{2.9957}{N} \le \frac{3}{N}$$
   - This makes explicit how small-cohort zero-event runs (such as $N=20$ clusters where $p_{\text{upper}} = 0.1391$) retain up to $\sim 14\%$ plausible event probability!
3. **Paired Risk Difference Uncertainty (`newcombe_paired_diff_ci`):**
   - Applies Newcombe (1998) Method 10 square-and-add Wilson score intervals accounting for within-pair concordance $\hat{\phi}$ across paired contingency counts $(n_{11}, n_{10}, n_{01}, n_{00})$, remaining strictly well-defined even when one comparator observes $0$ or $N$ cluster events.
4. **Cluster-Unit Integrity:**
   - Derived image variants ($m = 6$ per source cluster) are **never** treated as independent Bernoulli trials in Clopper–Pearson or McNemar denominators unless explicitly labeled item-level alongside cluster-level bounds (`DEV-M07-03`).
