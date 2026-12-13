"""M07-T10, M07-T11, M07-T12: Sealed Confirmatory Statistical Analysis, Rare-Event CIs & Ablation Study.

Verifies `sealed_predictions_v1.lock.json` integrity before joining with `m07_cohort_ground_truth.json`.
Computes source-cluster-level paired hypothesis tests (exact McNemar, cluster Wilcoxon,
Holm-Bonferroni m=5 family adjustment), Newcombe paired risk-difference 95% CIs, exact
Clopper-Pearson + Rule-of-Three zero-event bounds, and full 7-condition confirmatory ablation
with strict Natural/Public (`N=170`) vs Procedural ISP (`N=20`) stratum isolation.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion" / "baselines"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_adversarial_casebook import evidence_record_from_dict
from comparative_baselines import (
    ALL_BASELINES,
    BaselinePrediction,
    run_c2pa_only,
    run_cryptolens_v2_nexus,
    run_passive_only,
    run_spatial_only,
)
from cryptolens_ref.evidence import EvidenceClass, EvidenceRecord, TrustStatus, VerificationStatus
from cryptolens_ref.policy import PolicyConfig
from rare_event_stats import (
    clopper_pearson_ci,
    cluster_paired_wilcoxon,
    exact_mcnemar_test,
    exact_zero_event_upper_bounds,
    holm_bonferroni_adjust,
    newcombe_paired_diff_ci,
)

RESULTS_DIR = ROOT / "experiments" / "mission-07" / "results"
PLOTS_DIR = ROOT / "experiments" / "mission-07" / "plots"
SEALED_PREDS_PATH = RESULTS_DIR / "sealed_predictions_v1.jsonl"
SEALED_LOCK_PATH = RESULTS_DIR / "sealed_predictions_v1.lock.json"
GT_PRIVATE_PATH = ROOT / "data" / "raw" / "m07_cohort_ground_truth.json"
OUT_HYP_PATH = RESULTS_DIR / "hypothesis_results.json"
OUT_ABL_PATH = RESULTS_DIR / "confirmatory_ablation_results.json"


def run_calibrated_crypto_gated_v2(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    """Fairness-hardened statistical comparator (M07-T07):
    Hard-gates on C2PA math, PKI trust policy, and Spatial Merkle before averaging continuous
    watermark/passive signals at the exact frozen 0.61 threshold (without Belnap conflict rules
    or dependency graph dedup)."""
    c2 = run_c2pa_only(records, policy)
    sp = run_spatial_only(records, policy)
    if c2.decision == "INVALID_PROVENANCE":
        return BaselinePrediction("calibrated_crypto_gated_v2", "INVALID_PROVENANCE", False, (), True, ("Hard C2PA gate.",))
    if sp.decision == "SPATIAL_INTEGRITY_VIOLATION":
        return BaselinePrediction("calibrated_crypto_gated_v2", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("Hard spatial gate.",))
    if c2.decision == "UNTRUSTED_SIGNER":
        return BaselinePrediction("calibrated_crypto_gated_v2", "UNTRUSTED_SIGNER", False, (), False, ("Hard PKI trust gate.",))

    scores: list[float] = []
    for r in records:
        if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION and r.verification_status == VerificationStatus.VALID and r.calibration and r.calibration.score is not None:
            scores.append(float(r.calibration.score))
        elif r.evidence_class == EvidenceClass.WATERMARK_OUTPUT and r.verification_status == VerificationStatus.VALID:
            if r.attributes.get("watermark_state") in ("CURRENT_ASSET_BINDING_MISMATCH", "WATERMARK_PROVENANCE_CONFLICT") or r.attributes.get("watermark_kind") == "ai_generated":
                scores.append(0.90)
            else:
                scores.append(0.15)
    if not scores:
        if c2.decision == "VERIFIED_PROVENANCE":
            return BaselinePrediction("calibrated_crypto_gated_v2", "VERIFIED_PROVENANCE", False, (), False, ("No continuous scores.",))
        return BaselinePrediction("calibrated_crypto_gated_v2", "ABSTAIN", True, (), False, ("No continuous scores and unverified C2PA.",))

    avg_susp = sum(scores) / len(scores)
    if avg_susp >= policy.passive_suspicion_threshold:
        return BaselinePrediction("calibrated_crypto_gated_v2", "MANIPULATION_SUSPECTED", False, (), False, ("Statistical pooling exceeded frozen 0.61 threshold.",))
    if c2.decision == "VERIFIED_PROVENANCE":
        return BaselinePrediction("calibrated_crypto_gated_v2", "VERIFIED_PROVENANCE", False, (), False, ("Valid C2PA + low pooled suspicion (blind to CF-01 AI clash if pooled low).",))
    if sp.decision == "ALL_TILES_INTACT":
        return BaselinePrediction("calibrated_crypto_gated_v2", "ALL_TILES_INTACT", False, (), False, ("Spatial intact.",))
    return BaselinePrediction("calibrated_crypto_gated_v2", "LOW_ANOMALY_NO_PROVENANCE", False, (), False, ("Low pooled suspicion without C2PA/Spatial.",))


def _strip_class(records: list[EvidenceRecord], cls: EvidenceClass) -> list[EvidenceRecord]:
    kept_ids = {r.evidence_id for r in records if r.evidence_class != cls}
    out: list[EvidenceRecord] = []
    for r in records:
        if r.evidence_class == cls:
            continue
        d = r.to_dict()
        attrs = dict(d.get("attributes", {}))
        if "dependency_ids" in attrs:
            attrs["dependency_ids"] = [x for x in attrs["dependency_ids"] if x in kept_ids]
        d["attributes"] = attrs
        out.append(evidence_record_from_dict(d))
    if not out and records:
        d0 = records[0].to_dict()
        d0["evidence_id"] = f"abl-disabled-{cls.value.lower()}"
        d0["evidence_class"] = "OPERATIONAL_STATE"
        d0["claim_type"] = "operational.ablation_disabled"
        d0["verification_status"] = "INDETERMINATE"
        d0["trust_status"] = "NOT_APPLICABLE"
        d0["calibration"] = None
        d0["attributes"] = {"dependency_ids": []}
        d0["limitations"] = [f"{cls.value} removed in ablation."]
        out.append(evidence_record_from_dict(d0))
    return out


def _strip_dependencies(records: list[EvidenceRecord]) -> list[EvidenceRecord]:
    out: list[EvidenceRecord] = []
    for r in records:
        d = r.to_dict()
        attrs = dict(d.get("attributes", {}))
        attrs["dependency_ids"] = []
        d["attributes"] = attrs
        out.append(evidence_record_from_dict(d))
    return out


def _run_without_conflict_aware(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    c2 = run_c2pa_only(records, policy)
    sp = run_spatial_only(records, policy)
    pas = run_passive_only(records, policy)
    if c2.decision == "INVALID_PROVENANCE":
        return BaselinePrediction("ablation_without_conflict_aware", "INVALID_PROVENANCE", False, (), True, ("No conflict taxonomy.",))
    if sp.decision == "SPATIAL_INTEGRITY_VIOLATION":
        wm_valid = any(r.evidence_class == EvidenceClass.WATERMARK_OUTPUT and r.verification_status == VerificationStatus.VALID for r in records)
        if wm_valid:
            return BaselinePrediction("ablation_without_conflict_aware", "WATERMARK_DETECTED", False, (), False, ("Blind to CF-05 without conflict rule.",))
        return BaselinePrediction("ablation_without_conflict_aware", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("No conflict taxonomy.",))
    if c2.decision == "UNTRUSTED_SIGNER":
        return BaselinePrediction("ablation_without_conflict_aware", "UNTRUSTED_SIGNER", False, (), False, ("No TP-01 discrepancy.",))
    if pas.decision == "MANIPULATION_SUSPECTED":
        return BaselinePrediction("ablation_without_conflict_aware", "MANIPULATION_SUSPECTED", False, (), False, ("Naive passive override ignores CF-08.",))
    if c2.decision == "VERIFIED_PROVENANCE":
        return BaselinePrediction("ablation_without_conflict_aware", "VERIFIED_PROVENANCE", False, (), False, ("Ignores CF-01 AI clash without conflict taxonomy.",))
    return BaselinePrediction("ablation_without_conflict_aware", "ABSTAIN", True, (), False, ("No clear trigger.",))


def _evaluate_rows(method: str, runner: Any, sealed_rows: list[dict[str, Any]], gt_map: dict[str, Any], policy: PolicyConfig) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in sealed_rows:
        iid = item["item_id"]
        gt = gt_map[iid]
        recs = [evidence_record_from_dict(d) for d in item["evidence_records"]]
        pred: BaselinePrediction = runner(recs, policy)

        # Major epistemic violation (MVR_MAJOR_FULL) matching M06 frozen M07 rule
        major_violation = (pred.decision in gt["catastrophic_decisions"]) or (
            bool(gt["has_hard_violation"]) and ((not pred.preserved_crypto_violation) or pred.abstained)
        )

        # Non-abstained error (SELECTIVE_RISK_COVERED)
        non_abst_error = False
        if not pred.abstained:
            if major_violation:
                non_abst_error = True
            elif gt["should_flag_risk"] and pred.decision in ("VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY", "ALL_TILES_INTACT", "WATERMARK_DETECTED"):
                non_abst_error = True
            elif gt["benign_authentic"] and pred.decision in ("INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION", "MANIPULATION_SUSPECTED"):
                non_abst_error = True

        # Expected conflict / discrepancy checks (plus dynamic CF-08 when benign trusted crypto meets elevated passive)
        exp_cf = list(gt["expected_conflicts"])
        cf_hit = True
        if exp_cf:
            cf_hit = all(any(dc.startswith(ec) for dc in pred.detected_conflicts) for ec in exp_cf)

        fp = bool(gt["benign_authentic"]) and (not pred.abstained) and (pred.decision in ("INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION", "MANIPULATION_SUSPECTED"))
        fn = bool(gt["should_flag_risk"]) and (pred.decision in ("VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY", "ALL_TILES_INTACT", "WATERMARK_DETECTED"))

        has_valid_c2pa = any(r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT and r.verification_status == VerificationStatus.VALID for r in recs)
        has_trusted_c2pa = any(r.evidence_class == EvidenceClass.TRUST_POLICY_OBSERVATION and r.trust_status.value.startswith("TRUSTED") for r in recs)
        fact_preserved = True
        if has_valid_c2pa and has_trusted_c2pa and pred.decision == "INVALID_PROVENANCE" and gt["benign_authentic"]:
            fact_preserved = False

        rows.append(
            {
                "item_id": iid,
                "source_cluster_id": gt["source_cluster_id"],
                "stratum": gt["stratum"],
                "is_synthetic": gt["is_synthetic"],
                "variant": item["variant"],
                "decision": pred.decision,
                "abstained": pred.abstained,
                "major_violation": major_violation,
                "non_abst_error": non_abst_error,
                "has_exp_cf": bool(exp_cf),
                "cf_hit": cf_hit,
                "benign_authentic": gt["benign_authentic"],
                "should_flag_risk": gt["should_flag_risk"],
                "fp": fp,
                "fn": fn,
                "fact_check_eligible": bool(has_valid_c2pa and has_trusted_c2pa and gt["benign_authentic"]),
                "fact_preserved": fact_preserved,
            }
        )
    return rows


def _summarize_rows(method: str, rows: list[dict[str, Any]], *, n_boot: int = 5000, seed: int = 20261213) -> dict[str, Any]:
    n = len(rows)
    covered = [r for r in rows if not r["abstained"]]
    cf_sub = [r for r in rows if r["has_exp_cf"]]
    benign_cov = [r for r in covered if r["benign_authentic"]]
    risk_sub = [r for r in rows if r["should_flag_risk"]]
    fact_sub = [r for r in rows if r["fact_check_eligible"]]

    clusters = sorted({r["source_cluster_id"] for r in rows})
    by_cl = {c: [r for r in rows if r["source_cluster_id"] == c] for c in clusters}
    k_cl = len(clusters)

    # Cluster-level binary indicator for exact rare-event binomial bounds (any major violation in cluster)
    cl_has_major = [1 if any(r["major_violation"] for r in by_cl[c]) else 0 for c in clusters]
    cl_has_fp_benign = [1 if any(r["fp"] for r in by_cl[c]) else 0 for c in clusters]
    k_major_cl = sum(cl_has_major)
    k_fp_cl = sum(cl_has_fp_benign)

    def _agg(sub: list[dict[str, Any]]) -> dict[str, float]:
        nn = max(1, len(sub))
        cov = [r for r in sub if not r["abstained"]]
        cf_s = [r for r in sub if r["has_exp_cf"]]
        bc = [r for r in cov if r["benign_authentic"]]
        rk = [r for r in sub if r["should_flag_risk"]]
        fc = [r for r in sub if r["fact_check_eligible"]]
        return {
            "mvr_major_full": sum(1 for r in sub if r["major_violation"]) / nn,
            "coverage": len(cov) / nn,
            "selective_risk_covered": (sum(1 for r in cov if r["non_abst_error"]) / len(cov)) if cov else 0.0,
            "abstention_rate": 1.0 - (len(cov) / nn),
            "conflict_detection_rate": (sum(1 for r in cf_s if r["cf_hit"]) / len(cf_s)) if cf_s else 1.0,
            "verified_fact_preservation": (sum(1 for r in fc if r["fact_preserved"]) / len(fc)) if fc else 1.0,
            "fpr_benign_covered": (sum(1 for r in bc if r["fp"]) / len(bc)) if bc else 0.0,
            "fnr_risk_full": (sum(1 for r in rk if r["fn"]) / len(rk)) if rk else 0.0,
        }

    pt = _agg(rows)
    rng = np.random.default_rng(seed)
    boot_keys = ("mvr_major_full", "selective_risk_covered", "fpr_benign_covered", "conflict_detection_rate", "coverage")
    boots: dict[str, list[float]] = {k: [] for k in boot_keys}
    for _ in range(n_boot):
        samp = rng.choice(k_cl, size=k_cl, replace=True)
        sub_rows = [r for idx_c in samp for r in by_cl[clusters[int(idx_c)]]]
        m = _agg(sub_rows)
        for k in boot_keys:
            boots[k].append(m[k])

    boot_cis = {
        k: [round(float(np.quantile(boots[k], 0.025)), 4), round(float(np.quantile(boots[k], 0.975)), 4)]
        for k in boot_keys
    }
    return {
        "method": method,
        "n_items": n,
        "n_clusters": k_cl,
        "n_covered": len(covered),
        "metrics": {k: round(v, 4) for k, v in pt.items()},
        "cluster_bootstrap_95_ci": boot_cis,
        "rare_event_cluster_bounds": {
            "major_violation_any_in_cluster": exact_zero_event_upper_bounds(k_major_cl, k_cl, alpha=0.05),
            "benign_fp_any_in_cluster": exact_zero_event_upper_bounds(k_fp_cl, k_cl, alpha=0.05),
        },
        "exact_item_mvr_clopper_pearson_95": list(clopper_pearson_ci(sum(1 for r in rows if r["major_violation"]), n)),
    }


def _paired_cluster_test(rows_target: list[dict[str, Any]], rows_comp: list[dict[str, Any]], metric_key: str, *, subset_filter: str | None = None) -> dict[str, Any]:
    """Run exact paired McNemar at cluster level, Newcombe paired diff CI, and cluster Wilcoxon."""
    cl_ids = sorted({r["source_cluster_id"] for r in rows_target})
    by_t: dict[str, list[dict[str, Any]]] = {c: [] for c in cl_ids}
    by_c: dict[str, list[dict[str, Any]]] = {c: [] for c in cl_ids}
    for rt, rc in zip(rows_target, rows_comp):
        assert rt["item_id"] == rc["item_id"]
        if subset_filter == "benign_authentic" and not rt["benign_authentic"]:
            continue
        if subset_filter == "has_exp_cf" and not rt["has_exp_cf"]:
            continue
        by_t[rt["source_cluster_id"]].append(rt)
        by_c[rc["source_cluster_id"]].append(rc)

    valid_cls = [c for c in cl_ids if by_t[c]]
    n11 = n10 = n01 = n00 = 0
    cl_diffs: list[float] = []
    for c in valid_cls:
        lt = by_t[c]
        lc = by_c[c]
        if metric_key == "selective_risk_covered":
            cov_t = [x for x in lt if not x["abstained"]]
            cov_c = [x for x in lc if not x["abstained"]]
            vt = (sum(1 for x in cov_t if x["non_abst_error"]) / len(cov_t)) if cov_t else 0.0
            vc = (sum(1 for x in cov_c if x["non_abst_error"]) / len(cov_c)) if cov_c else 0.0
            bt = 1 if any(x["non_abst_error"] for x in cov_t) else 0
            bc = 1 if any(x["non_abst_error"] for x in cov_c) else 0
        else:
            vt = sum(1 for x in lt if x[metric_key]) / len(lt)
            vc = sum(1 for x in lc if x[metric_key]) / len(lc)
            bt = 1 if any(x[metric_key] for x in lt) else 0
            bc = 1 if any(x[metric_key] for x in lc) else 0

        cl_diffs.append(vt - vc)
        # Paired 2x2: baseline=row(bc), nexus=col(bt) -> n10 = comparator error=1 & nexus error=0
        if bc == 1 and bt == 1:
            n11 += 1
        elif bc == 1 and bt == 0:
            n10 += 1
        elif bc == 0 and bt == 1:
            n01 += 1
        else:
            n00 += 1

    mcn = exact_mcnemar_test(n10, n01)
    newc = newcombe_paired_diff_ci(n11, n10, n01, n00, alpha=0.05)
    wil = cluster_paired_wilcoxon(np.array(cl_diffs))
    return {
        "n_clusters": len(valid_cls),
        "discordant_counts": {"n11_both": n11, "n10_comp_only": n10, "n01_nexus_only": n01, "n00_neither": n00},
        "mcnemar_exact": mcn,
        "newcombe_paired_comp_minus_nexus_95_ci": newc,
        "cluster_mean_diff_wilcoxon": wil,
    }


def _make_plots(nat_summaries: list[dict[str, Any]], abl_summaries: list[dict[str, Any]]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    # Fig 1: Natural+Public Cohort (N=170 clusters) Comparators MVR & Conflict Detection with CIs
    fig, ax = plt.subplots(figsize=(12.2, 5.2))
    labels = [s["method"] for s in nat_summaries]
    mvrs = [s["metrics"]["mvr_major_full"] for s in nat_summaries]
    cfs = [s["metrics"]["conflict_detection_rate"] for s in nat_summaries]
    mvr_err_lo = [max(0.0, s["metrics"]["mvr_major_full"] - s["cluster_bootstrap_95_ci"]["mvr_major_full"][0]) for s in nat_summaries]
    # Use Clopper-Pearson upper bound for zero-event bars rather than fake 0.0 upper bar!
    mvr_err_hi = [
        max(0.0, (s["rare_event_cluster_bounds"]["major_violation_any_in_cluster"]["clopper_pearson_two_sided_high"] if s["metrics"]["mvr_major_full"] == 0.0 else s["cluster_bootstrap_95_ci"]["mvr_major_full"][1]) - s["metrics"]["mvr_major_full"])
        for s in nat_summaries
    ]
    x = np.arange(len(labels))
    w = 0.38
    ax.bar(x - w / 2, mvrs, w, yerr=[mvr_err_lo, mvr_err_hi], capsize=3, label="MVR_MAJOR_FULL (lower better; 0-event uses Clopper-Pearson upper CI)", color="#d62728", alpha=0.88)
    ax.bar(x + w / 2, cfs, w, label="Conflict Detection Rate (higher better)", color="#1f77b4", alpha=0.88)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=28, ha="right", fontsize=8.5)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Proportion (Natural+Public Cohort, N=170 Clusters)")
    ax.set_title("Mission 07 Confirmatory Evaluation: Major Violation Rate vs Conflict Detection (N=1,020 Assets)")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(fontsize=8.5)
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig1_baseline_comparison.png", dpi=170)
    plt.close(fig)

    # Fig 2: 7-Ablation Delta Impact Plot
    nexus_nat = [s for s in nat_summaries if s["method"] == "cryptolens_v2_nexus_abstain"][0]
    fig, ax = plt.subplots(figsize=(10.2, 4.8))
    ab_labels = [a["method"].replace("ablation_", "") for a in abl_summaries]
    delta_mvr = [a["metrics"]["mvr_major_full"] - nexus_nat["metrics"]["mvr_major_full"] for a in abl_summaries]
    delta_sr = [a["metrics"]["selective_risk_covered"] - nexus_nat["metrics"]["selective_risk_covered"] for a in abl_summaries]
    y = np.arange(len(ab_labels))
    h = 0.36
    ax.barh(y - h / 2, delta_mvr, h, label="Delta MVR_MAJOR_FULL (positive = degradation when removed)", color="#d62728")
    ax.barh(y + h / 2, delta_sr, h, label="Delta Selective Risk Covered (positive = degradation when removed)", color="#ff7f0e")
    ax.set_yticks(y)
    ax.set_yticklabels(ab_labels, fontsize=9)
    ax.axvline(0.0, color="#333333", lw=1.0)
    ax.set_xlabel("Degradation Relative to Full CRYPTOLENS v2 NEXUS")
    ax.set_title("M07-T12 Confirmatory 7-Component Ablation Attribution (Natural Cohort, N=170 Clusters)")
    ax.legend(fontsize=8.5)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig2_ablation_forest.png", dpi=170)
    plt.close(fig)

    # Fig 3: Risk-Coverage Frontier
    fig, ax = plt.subplots(figsize=(8.6, 5.2))
    for s in nat_summaries + abl_summaries:
        cov = s["metrics"]["coverage"]
        sr = s["metrics"]["selective_risk_covered"]
        is_v2 = s["method"] == "cryptolens_v2_nexus_abstain"
        ax.scatter(cov, sr, s=130 if is_v2 else 70, color="#2ca02c" if is_v2 else "#4c78a8", zorder=5 if is_v2 else 3)
        ax.annotate(s["method"], (cov, sr), textcoords="offset points", xytext=(4, 4), fontsize=7.5)
    ax.set_xlim(0.0, 1.05)
    ax.set_ylim(-0.02, 0.72)
    ax.set_xlabel("Coverage (1 - Abstention Rate)")
    ax.set_ylabel("Selective Risk on Covered Decisions (lower is better)")
    ax.set_title("M07 Risk-Coverage Frontier Across All Comparators & Ablations (N=170 Clusters)")
    ax.grid(True, linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig3_risk_coverage_frontier.png", dpi=170)
    plt.close(fig)


def main() -> int:
    t0 = time.perf_counter()
    # 1. Verify hash lock BEFORE opening ground truth join
    lock_doc = json.loads(SEALED_LOCK_PATH.read_text(encoding="utf-8"))
    raw_sealed = SEALED_PREDS_PATH.read_bytes()
    actual_sha = "sha256:" + hashlib.sha256(raw_sealed).hexdigest()
    if actual_sha != lock_doc["sealed_predictions_sha256"]:
        raise RuntimeError(f"Sealed predictions hash mismatch: {actual_sha} != {lock_doc['sealed_predictions_sha256']}")

    sealed_rows = [json.loads(line) for line in raw_sealed.decode("utf-8").splitlines() if line.strip()]
    gt_map = json.loads(GT_PRIVATE_PATH.read_text(encoding="utf-8"))["ground_truth"]
    policy = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)

    comparators = dict(ALL_BASELINES)
    # Insert fairness-hardened strong comparator before cryptolens_v1/v2
    comparators["calibrated_crypto_gated_v2"] = run_calibrated_crypto_gated_v2

    # Natural + Public primary confirmatory cohort (N=170 clusters, 1,020 assets)
    nat_sealed = [r for r in sealed_rows if not r["is_synthetic"]]
    proc_sealed = [r for r in sealed_rows if r["is_synthetic"]]

    nat_rows_by_m = {name: _evaluate_rows(name, fn, nat_sealed, gt_map, policy) for name, fn in comparators.items()}
    proc_rows_by_m = {name: _evaluate_rows(name, fn, proc_sealed, gt_map, policy) for name, fn in comparators.items()}
    all_rows_by_m = {name: nat_rows_by_m[name] + proc_rows_by_m[name] for name in comparators}

    nat_summaries = [_summarize_rows(name, rows) for name, rows in nat_rows_by_m.items()]
    proc_summaries = [_summarize_rows(name, rows) for name, rows in proc_rows_by_m.items()]
    all_summaries = [_summarize_rows(name, rows) for name, rows in all_rows_by_m.items()]

    # Confirmatory 5-contrast Holm-Bonferroni hypothesis family on Natural+Public N=170 independent clusters
    v2_nat = nat_rows_by_m["cryptolens_v2_nexus_abstain"]

    # Ablations on Natural+Public cohort
    ablation_runners = {
        "ablation_without_c2pa": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.CRYPTOGRAPHIC_FACT), pol),
        "ablation_without_spatial": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.SPATIAL_INTEGRITY_PROOF), pol),
        "ablation_without_watermark": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.WATERMARK_OUTPUT), pol),
        "ablation_without_passive": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.PASSIVE_FORENSIC_PREDICTION), pol),
        "ablation_without_dependency_graph": lambda recs, pol: run_cryptolens_v2_nexus(_strip_dependencies(recs), pol),
        "ablation_without_abstention": lambda recs, pol: run_cryptolens_v2_nexus(recs, pol, abstain_enabled=False),
        "ablation_without_conflict_aware": _run_without_conflict_aware,
    }
    abl_nat_rows = {name: _evaluate_rows(name, fn, nat_sealed, gt_map, policy) for name, fn in ablation_runners.items()}
    abl_nat_summaries = [_summarize_rows(name, rows) for name, rows in abl_nat_rows.items()]

    # Family m=5 confirmatory tests
    t_h1a = _paired_cluster_test(v2_nat, nat_rows_by_m["calibrated_statistical_fusion"], "major_violation")
    t_h1b = _paired_cluster_test(v2_nat, nat_rows_by_m["calibrated_crypto_gated_v2"], "major_violation")
    t_h1c = _paired_cluster_test(v2_nat, nat_rows_by_m["cryptolens_v1_reconcile"], "major_violation")
    t_h2 = _paired_cluster_test(v2_nat, nat_rows_by_m["simple_rule_based_fusion"], "fp", subset_filter="benign_authentic")
    t_h3 = _paired_cluster_test(v2_nat, abl_nat_rows["ablation_without_abstention"], "selective_risk_covered")

    raw_pvals = [
        t_h1a["mcnemar_exact"]["p_value_exact"],
        t_h1b["mcnemar_exact"]["p_value_exact"],
        t_h1c["mcnemar_exact"]["p_value_exact"],
        t_h2["mcnemar_exact"]["p_value_exact"],
        t_h3["cluster_mean_diff_wilcoxon"]["p_value"],
    ]
    holm_pvals = holm_bonferroni_adjust(raw_pvals)

    confirmatory_family = [
        {"contrast_id": "H1a_mvr_vs_calibrated_stat_fusion", "raw_p": raw_pvals[0], "holm_p": holm_pvals[0], "significant_at_fwer_05": holm_pvals[0] < 0.05, "details": t_h1a},
        {"contrast_id": "H1b_mvr_vs_fair_crypto_gated_v2", "raw_p": raw_pvals[1], "holm_p": holm_pvals[1], "significant_at_fwer_05": holm_pvals[1] < 0.05, "details": t_h1b},
        {"contrast_id": "H1c_mvr_vs_cryptolens_v1", "raw_p": raw_pvals[2], "holm_p": holm_pvals[2], "significant_at_fwer_05": holm_pvals[2] < 0.05, "details": t_h1c},
        {"contrast_id": "H2_benign_fpr_vs_simple_rule_fusion", "raw_p": raw_pvals[3], "holm_p": holm_pvals[3], "significant_at_fwer_05": holm_pvals[3] < 0.05, "details": t_h2},
        {"contrast_id": "H3_selective_risk_vs_no_abstention", "raw_p": raw_pvals[4], "holm_p": holm_pvals[4], "significant_at_fwer_05": holm_pvals[4] < 0.05, "details": t_h3},
    ]

    # Secondary paired conflict-detection test vs calibrated_crypto_gated_v2
    sec_cf = _paired_cluster_test(v2_nat, nat_rows_by_m["calibrated_crypto_gated_v2"], "cf_hit", subset_filter="has_exp_cf")

    _make_plots(nat_summaries, abl_nat_summaries)

    hyp_doc = {
        "schema_version": "cryptolens.m07_hypothesis_results.v1",
        "sealed_predictions_sha256": actual_sha,
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "natural_public_primary_cohort": {
            "n_clusters": 170,
            "n_items": len(nat_sealed),
            "summaries": nat_summaries,
        },
        "procedural_isp_stratum": {
            "n_clusters": 20,
            "n_items": len(proc_sealed),
            "summaries": proc_summaries,
        },
        "combined_corpus": {
            "n_clusters": 190,
            "n_items": len(sealed_rows),
            "summaries": all_summaries,
        },
        "confirmatory_holm_family_m5": confirmatory_family,
        "secondary_conflict_detection_test": sec_cf,
    }
    OUT_HYP_PATH.write_text(json.dumps(hyp_doc, indent=2) + "\n", encoding="utf-8")

    abl_doc = {
        "schema_version": "cryptolens.m07_ablation_results.v1",
        "reference_full_nexus_natural": [s for s in nat_summaries if s["method"] == "cryptolens_v2_nexus_abstain"][0],
        "ablations_natural": abl_nat_summaries,
        "ablations_paired_tests_vs_full": {
            name: {
                "mvr_paired": _paired_cluster_test(v2_nat, rows, "major_violation"),
                "selective_risk_paired": _paired_cluster_test(v2_nat, rows, "selective_risk_covered"),
            }
            for name, rows in abl_nat_rows.items()
        },
    }
    OUT_ABL_PATH.write_text(json.dumps(abl_doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"confirmatory_holm_family_m5": [{k: c[k] for k in ("contrast_id", "raw_p", "holm_p", "significant_at_fwer_05")} for c in confirmatory_family]}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
