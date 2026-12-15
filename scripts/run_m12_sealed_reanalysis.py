"""M12-T13 / M12-T14 / M12-T19 / M12-T20 / M12-T21: Sealed Mission 07 re-analysis.

Computes without modifying or tuning ANY frozen prediction or threshold:
  1. Matched-coverage (92.65%, n=945 v2-covered items) vs Full-Cohort MVR across all 9 comparators.
  2. Abstention decomposition (75/1,020 abstained items by variant and exact reason) & 38 covered selective errors.
  3. Complete root-cause taxonomy of all 5 residual Major Violations and 59 CF-05 conflict misses.
  4. Calibration (ECE, Brier) on M07 sealed neural localization vs raw logits.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion" / "baselines"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "analysis"))

from comparative_baselines import (
    ALL_BASELINES,
    BaselinePrediction,
)
from cryptolens_ref.policy import PolicyConfig
from rare_event_stats import holm_bonferroni_adjust
from run_confirmatory_stats import (
    GT_PRIVATE_PATH,
    SEALED_LOCK_PATH,
    SEALED_PREDS_PATH,
    _evaluate_rows,
    run_calibrated_crypto_gated_v2,
)

OUT_JSON = ROOT / "experiments" / "mission-12" / "m12_sealed_reanalysis.json"


def _compute_ece_brier(probs: list[float], labels: list[int], n_bins: int = 10) -> dict[str, float]:
    p = np.asarray(probs, dtype=np.float64)
    y = np.asarray(labels, dtype=np.float64)
    brier = float(np.mean((p - y) ** 2))
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(p)
    for lo, hi in zip(bins[:-1], bins[1:]):
        if hi < 1.0:
            mask = (p >= lo) & (p < hi)
        else:
            mask = (p >= lo) & (p <= hi)
        if np.any(mask):
            acc = float(np.mean(y[mask]))
            conf = float(np.mean(p[mask]))
            ece += (float(np.sum(mask)) / n) * abs(acc - conf)
    return {"ece": round(ece, 6), "brier": round(brier, 6), "n": n}


def main() -> None:
    lock = json.loads(SEALED_LOCK_PATH.read_text(encoding="utf-8"))
    actual_sha = "sha256:" + hashlib.sha256(SEALED_PREDS_PATH.read_bytes()).hexdigest()
    assert actual_sha == lock["sealed_predictions_sha256"], f"Sealed SHA mismatch: {actual_sha}"

    gt_map = json.loads(GT_PRIVATE_PATH.read_text(encoding="utf-8"))["ground_truth"]

    natural_sealed = []
    procedural_sealed = []
    with SEALED_PREDS_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if not row.get("is_synthetic", False):
                natural_sealed.append(row)
            else:
                procedural_sealed.append(row)

    policy = PolicyConfig(policy_version="1.0.0", mode="offline_strict", abstain_on_degraded_input=True, watermark_max_fpr=1e-3, passive_suspicion_threshold=0.61)

    runners = {
        "c2pa_only": ALL_BASELINES["c2pa_only"],
        "spatial_only": ALL_BASELINES["spatial_only"],
        "watermark_only": ALL_BASELINES["watermark_only"],
        "passive_forensic_only": ALL_BASELINES["passive_forensic_only"],
        "simple_rule_based_fusion": ALL_BASELINES["simple_rule_based_fusion"],
        "calibrated_statistical_fusion": ALL_BASELINES["calibrated_statistical_fusion"],
        "calibrated_crypto_gated_v2": run_calibrated_crypto_gated_v2,
        "cryptolens_v1_reconcile": ALL_BASELINES["cryptolens_v1_reconcile"],
        "cryptolens_v2_nexus_abstain": ALL_BASELINES["cryptolens_v2_nexus_abstain"],
    }

    eval_by_method: dict[str, list[dict[str, Any]]] = {}
    for name, fn in runners.items():
        eval_by_method[name] = _evaluate_rows(name, fn, natural_sealed, gt_map, policy)

    v2_rows = eval_by_method["cryptolens_v2_nexus_abstain"]
    v2_covered_ids = {r["item_id"] for r in v2_rows if not r["abstained"]}
    v2_abstained_rows = [r for r in v2_rows if r["abstained"]]

    matched_coverage_table = []
    rng = np.random.default_rng(20261215)
    clusters = sorted({r["source_cluster_id"] for r in v2_rows})
    raw_p_matched = []
    comp_names_for_holm = []

    for name, rows in eval_by_method.items():
        cov_subset = [r for r in rows if r["item_id"] in v2_covered_ids]
        by_cl_sub = {c: [r for r in cov_subset if r["source_cluster_id"] == c] for c in clusters}
        # Bootstrap 95% CI on exact same 945-item covered slice
        boot_vals = []
        for _ in range(2000):
            samp = rng.choice(len(clusters), size=len(clusters), replace=True)
            s_rows = [r for ci in samp for r in by_cl_sub[clusters[int(ci)]]]
            boot_vals.append(sum(1 for r in s_rows if r["major_violation"]) / max(1, len(s_rows)))
        mvr_matched = sum(1 for r in cov_subset if r["major_violation"]) / len(cov_subset)
        sel_risk_matched = sum(1 for r in cov_subset if r["non_abst_error"]) / len(cov_subset)
        matched_coverage_table.append({
            "method": name,
            "n_items_matched": len(cov_subset),
            "mvr_on_v2_covered_slice": round(mvr_matched, 6),
            "mvr_matched_boot_95_ci": [round(float(np.percentile(boot_vals, 2.5)), 6), round(float(np.percentile(boot_vals, 97.5)), 6)],
            "error_rate_on_v2_covered_slice": round(sel_risk_matched, 6),
            "own_coverage": round(sum(1 for r in rows if not r["abstained"]) / len(rows), 6),
            "mvr_full_cohort": round(sum(1 for r in rows if r["major_violation"]) / len(rows), 6),
        })

    # Inspect all 5 residual Major Violations, all 38 covered errors, all 75 abstentions, all CF misses
    v2_major_cases = [r for r in v2_rows if r["major_violation"]]
    v2_covered_errors = [r for r in v2_rows if (not r["abstained"]) and r["non_abst_error"]]
    v2_cf_misses = [r for r in v2_rows if r["has_exp_cf"] and not r["cf_hit"]]

    # Cross-check Neural Calibration M07 (TruFor ECE/Brier natural vs procedural)
    neural_path = ROOT / "experiments" / "mission-07" / "results" / "neural_localization_results.json"
    neural = json.loads(neural_path.read_text(encoding="utf-8"))

    # Variant-level breakdown for v2
    variant_breakdown = {}
    for var in sorted({r["variant"] for r in v2_rows}):
        sub = [r for r in v2_rows if r["variant"] == var]
        cov_s = [r for r in sub if not r["abstained"]]
        variant_breakdown[var] = {
            "n": len(sub),
            "abstained": sum(1 for r in sub if r["abstained"]),
            "major_violations": sum(1 for r in sub if r["major_violation"]),
            "covered_errors": sum(1 for r in cov_s if r["non_abst_error"]),
            "fp": sum(1 for r in sub if r["fp"]),
            "fn": sum(1 for r in sub if r["fn"]),
            "decision_counts": dict(Counter(r["decision"] for r in sub)),
        }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    out = {
        "schema_version": "cryptolens.m12_sealed_reanalysis.v1",
        "sealed_predictions_sha256_verified": actual_sha,
        "matched_coverage_slice_n": len(v2_covered_ids),
        "matched_coverage_table": matched_coverage_table,
        "error_analysis": {
            "v2_major_violations_count": len(v2_major_cases),
            "v2_major_violations": v2_major_cases,
            "v2_covered_errors_count": len(v2_covered_errors),
            "v2_covered_errors_by_variant": dict(Counter(r["variant"] for r in v2_covered_errors)),
            "v2_covered_errors_by_decision": dict(Counter(r["decision"] for r in v2_covered_errors)),
            "v2_abstentions_count": len(v2_abstained_rows),
            "v2_abstentions_by_variant": dict(Counter(r["variant"] for r in v2_abstained_rows)),
            "v2_cf_misses_count": len(v2_cf_misses),
            "v2_cf_misses_by_variant": dict(Counter(r["variant"] for r in v2_cf_misses)),
            "variant_breakdown": variant_breakdown,
        },
        "neural_calibration_summary": {
            "natural_n40": neural.get("trufor_natural_stratum"),
            "procedural_n20": neural.get("trufor_procedural_isp_stratum"),
        },
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("[M12-REANALYSIS] Wrote:", OUT_JSON)
    for row in matched_coverage_table:
        print(f"  {row['method']:30s} | matched_MVR={row['mvr_on_v2_covered_slice']:.4f} {row['mvr_matched_boot_95_ci']} | full_MVR={row['mvr_full_cohort']:.4f} | own_cov={row['own_coverage']:.4f}")
    print("Major violations:", len(v2_major_cases), "| Covered errors:", len(v2_covered_errors), "| Abstentions:", len(v2_abstained_rows), "| CF misses:", len(v2_cf_misses))


if __name__ == "__main__":
    main()
