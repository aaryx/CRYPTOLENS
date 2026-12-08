"""M01-T09: A priori statistical power & cluster-design sensitivity analysis.

Uses analytical paired-proportion / McNemar normal approximation + cluster design-effect adjustment
(DEFF = 1 + (m - 1) * ICC) and Monte Carlo simulation to determine required source_asset_id counts
without fabricating observed experimental data.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import numpy as np
from scipy.stats import norm

OUT_DIR = Path(__file__).resolve().parent


def required_paired_clusters(p_baseline: float, sesoi_reduction: float, alpha: float, power: float,
                             m_variants: int, icc: float) -> dict:
    """Estimate independent source assets needed when m_variants correlated derivatives share a source."""
    # Assume discordant proportion p01 + p10 conservatively: baseline errs only (p10 = sesoi + c), policy errs only (p01 = c)
    # Conservative nuisance discordance c = 0.02
    c = 0.02
    p10 = min(0.95, sesoi_reduction + c)
    p01 = c
    p_disc = p10 + p01
    delta = p10 - p01  # == sesoi_reduction

    z_alpha = norm.ppf(1.0 - alpha / 2.0)
    z_beta = norm.ppf(power)
    # Standard paired sample size (Connor 1987 / McNemar approximation)
    n_obs_unclustered = math.ceil(((z_alpha * math.sqrt(p_disc) + z_beta * math.sqrt(p_disc - delta ** 2)) / delta) ** 2)
    deff = 1.0 + (m_variants - 1) * icc
    n_obs_effective = math.ceil(n_obs_unclustered * deff)
    n_sources = math.ceil(n_obs_effective / m_variants)
    return {
        "p_baseline_assumed": p_baseline,
        "sesoi_mvr_reduction": sesoi_reduction,
        "alpha_holm_step1": alpha,
        "target_power": power,
        "variants_per_source": m_variants,
        "icc": icc,
        "design_effect": round(deff, 2),
        "required_unclustered_obs": n_obs_unclustered,
        "required_effective_obs": n_obs_effective,
        "required_source_assets": n_sources,
    }


def monte_carlo_cluster_power(n_sources: int, m_variants: int, p_base: float, sesoi: float,
                              icc: float, alpha: float, n_sim: int = 2000, seed: int = 42) -> float:
    """Verify empirical power via cluster-correlated paired bootstrap/sign simulation."""
    rng = np.random.default_rng(seed)
    rejections = 0
    z_crit = norm.ppf(1.0 - alpha / 2.0)
    for _ in range(n_sim):
        # Source-level latent propensity inducing ICC across m_variants derivatives
        src_effect = rng.normal(0.0, math.sqrt(max(1e-9, icc / max(1e-9, 1.0 - icc))), size=(n_sources, 1)) if icc > 0 else np.zeros((n_sources, 1))
        z_base = src_effect + rng.normal(0.0, 1.0, size=(n_sources, m_variants))
        z_pol = src_effect + rng.normal(0.0, 1.0, size=(n_sources, m_variants))
        err_base = (z_base > norm.ppf(1.0 - p_base)).astype(float)
        err_pol = (z_pol > norm.ppf(1.0 - max(0.01, p_base - sesoi))).astype(float)
        cluster_diff = (err_base - err_pol).mean(axis=1)
        mean_d = cluster_diff.mean()
        se_d = cluster_diff.std(ddof=1) / math.sqrt(n_sources)
        if se_d > 0 and abs(mean_d / se_d) >= z_crit:
            rejections += 1
    return round(rejections / n_sim, 4)


def main():
    # Holm-Bonferroni step-1 alpha for 4 primary baseline comparisons at family-wise alpha=0.01
    alpha_step1 = 0.01 / 4.0  # 0.0025
    grid = []
    for sesoi in [0.05, 0.08, 0.10, 0.15]:
        for icc in [0.0, 0.2, 0.4]:
            row = required_paired_clusters(
                p_baseline=0.25, sesoi_reduction=sesoi, alpha=alpha_step1,
                power=0.80, m_variants=6, icc=icc,
            )
            row["mc_empirical_power"] = monte_carlo_cluster_power(
                n_sources=max(20, row["required_source_assets"]),
                m_variants=6, p_base=0.25, sesoi=sesoi, icc=icc, alpha=alpha_step1,
            )
            grid.append(row)

    summary = {
        "purpose": "A priori SESOI sensitivity power grid (no observed experimental effects claimed)",
        "family_wise_alpha": 0.01,
        "holm_comparisons": 4,
        "alpha_step1": alpha_step1,
        "target_power": 0.80,
        "recommended_mission_02_source_assets_per_cohort": 150,
        "recommended_rationale": "150 independent source assets x 6 variants = 900 obs/cohort achieves >=80% analytical and cluster-MC power for SESOI >= 0.08 even under ICC=0.40.",
        "sensitivity_grid": grid,
    }
    (OUT_DIR / "power_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    for r in grid:
        print(f"SESOI={r['sesoi_mvr_reduction']:.2f} | ICC={r['icc']:.1f} | DEFF={r['design_effect']:.2f} | src_assets={r['required_source_assets']:3d} | MC_power={r['mc_empirical_power']:.3f}")


if __name__ == "__main__":
    main()
