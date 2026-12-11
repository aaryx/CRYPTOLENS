"""M06-T15 Statistical Power & Minimum Detectable Effect (MDE) Calculator for Mission 07."""

from __future__ import annotations

import json
import math
from pathlib import Path

from scipy import stats


def _mcnemar_power(n_clusters: int, p01: float, p10: float, alpha: float = 0.01) -> float:
    """Exact normal-approximation power for paired McNemar discordant cluster proportions (with Holm alpha=0.05/5=0.01)."""
    z_a = float(stats.norm.ppf(1.0 - alpha / 2.0))
    p_disc = p01 + p10
    diff = abs(p10 - p01)
    if p_disc <= 0.0:
        return 0.0
    num = math.sqrt(n_clusters) * diff - z_a * math.sqrt(p_disc)
    den = math.sqrt(max(1e-12, p_disc - diff * diff))
    return float(stats.norm.cdf(num / den))


def _two_prop_mde(n_per_group: int, p_base: float, power: float = 0.80, alpha: float = 0.01, deff: float = 1.0) -> float:
    n_eff = n_per_group / deff
    z_a = float(stats.norm.ppf(1.0 - alpha / 2.0))
    z_b = float(stats.norm.ppf(power))
    # Solve minimal delta > 0 where normal-approx power >= 0.80
    for step in range(1, 500):
        delta = step * 0.001
        p2 = min(0.999, p_base + delta)
        pbar = 0.5 * (p_base + p2)
        se0 = math.sqrt(2.0 * pbar * (1.0 - pbar) / n_eff)
        se1 = math.sqrt((p_base * (1.0 - p_base) + p2 * (1.0 - p2)) / n_eff)
        if se1 <= 0:
            continue
        z_stat = (delta - z_a * se0) / se1
        if z_stat >= z_b:
            return round(delta, 4)
    return 1.0


def main() -> int:
    # Holm-Bonferroni corrected family alpha across 3 primary hypotheses + 2 key secondary endpoints (m=5 -> min alpha=0.01)
    out = {
        "alpha_family": 0.05,
        "holm_min_alpha": 0.01,
        "target_power": 0.80,
        "cohorts": {
            "N150_clusters": {
                "effective_independent_clusters_deff_1_0": 150,
                "mde_h1_mvr_delta_from_0_05": _two_prop_mde(150, 0.05, power=0.80, alpha=0.01, deff=1.0),
                "mde_h2_fpr_delta_from_0_15": _two_prop_mde(150, 0.15, power=0.80, alpha=0.01, deff=1.0),
                "mde_h3_selective_risk_delta_from_0_10": _two_prop_mde(150, 0.10, power=0.80, alpha=0.01, deff=1.0),
                "mcnemar_power_p01_001_p10_011": round(_mcnemar_power(150, 0.01, 0.11, alpha=0.01), 4),
            },
            "N200_clusters": {
                "effective_independent_clusters_deff_1_0": 200,
                "mde_h1_mvr_delta_from_0_05": _two_prop_mde(200, 0.05, power=0.80, alpha=0.01, deff=1.0),
                "mde_h2_fpr_delta_from_0_15": _two_prop_mde(200, 0.15, power=0.80, alpha=0.01, deff=1.0),
                "mcnemar_power_p01_001_p10_011": round(_mcnemar_power(200, 0.01, 0.11, alpha=0.01), 4),
            },
            "N150_with_subimage_deff_1_25": {
                "effective_clusters_n_eff": 120,
                "mde_h1_mvr_delta_from_0_05": _two_prop_mde(150, 0.05, power=0.80, alpha=0.01, deff=1.25),
                "mde_h2_fpr_delta_from_0_15": _two_prop_mde(150, 0.15, power=0.80, alpha=0.01, deff=1.25),
            },
        },
        "wilson_half_width_at_n150_p05_alpha01": round(
            1.645 * math.sqrt(0.05 * 0.95 / 150), 4
        ),
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
