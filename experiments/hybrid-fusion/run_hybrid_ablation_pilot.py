"""M06-T14 Hybrid Fusion Pilot Evaluation & 7-Condition Ablation Study.

Evaluates all 8 comparative baselines (`comparative_baselines.py`) and 7 systematic
ablations across `adversarial_casebook_m06.json` (`>= 56` cross-signal scenarios across
24 source clusters), computing cluster-level 95% bootstrap CIs, selective risk-coverage,
E2E 4-signal latency & peak Python RSS/tracemalloc memory, and saving figures.
"""

from __future__ import annotations

import copy
import io
import json
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "baselines"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_adversarial_casebook import CASEBOOK_PATH, _build_synthetic_image_bytes, evidence_record_from_dict
from comparative_baselines import (
    ALL_BASELINES,
    BaselinePrediction,
    run_c2pa_only,
    run_cryptolens_v2_nexus,
)
from cryptolens_ref.evidence import EvidenceClass, EvidenceRecord, VerificationStatus
from cryptolens_ref.fusion_v2 import reconcile_v2
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.spatial import CanonicalBounds, build_commitment, canonicalize_image_bytes

OUT_DIR = Path(__file__).resolve().parent
FIG_DIR = OUT_DIR / "figures"
RESULTS_PATH = OUT_DIR / "hybrid_ablation_results_m06.json"


def _strip_class(records: list[EvidenceRecord], cls: EvidenceClass) -> list[EvidenceRecord]:
    kept_ids = {r.evidence_id for r in records if r.evidence_class != cls}
    out: list[EvidenceRecord] = []
    for r in records:
        if r.evidence_class == cls:
            continue
        attrs = dict(r.attributes)
        if "dependency_ids" in attrs:
            attrs["dependency_ids"] = [d for d in attrs["dependency_ids"] if d in kept_ids]
        d = r.to_dict()
        d["attributes"] = attrs
        out.append(evidence_record_from_dict(d))
    if not out and records:
        first = records[0].to_dict()
        first["evidence_id"] = f"ablation-disabled-{cls.value.lower()}"
        first["evidence_class"] = "OPERATIONAL_STATE"
        first["claim_type"] = "operational.ablation_disabled"
        first["verification_status"] = "UNAVAILABLE"
        first["trust_status"] = "NOT_APPLICABLE"
        first["calibration"] = None
        first["attributes"] = {"dependency_ids": []}
        first["limitations"] = [f"{cls.value} disabled in M06-T14 ablation."]
        out.append(evidence_record_from_dict(first))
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
    sp = [r for r in records if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF and r.verification_status == VerificationStatus.INVALID]
    if c2.decision == "INVALID_PROVENANCE":
        return BaselinePrediction("ablation_without_conflict_aware", "INVALID_PROVENANCE", False, (), True, ("No conflict taxonomy applied.",))
    if c2.decision == "UNTRUSTED_SIGNER":
        return BaselinePrediction("ablation_without_conflict_aware", "UNTRUSTED_SIGNER", False, (), False, ("No conflict taxonomy applied.",))
    if sp:
        # Without CF-05 / discrepancy linking, still fails spatial only if spatial-only triggers, misses CF-01/CF-03/CF-08
        wm_valid = any(r.evidence_class == EvidenceClass.WATERMARK_OUTPUT and r.verification_status == VerificationStatus.VALID for r in records)
        if wm_valid:
            # Simulates naive preference when conflict rules between WM & Spatial are absent
            return BaselinePrediction("ablation_without_conflict_aware", "WATERMARK_DETECTED", False, (), False, ("Blind to CF-05 when conflict rules disabled.",))
        return BaselinePrediction("ablation_without_conflict_aware", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("No conflict taxonomy.",))
    if c2.decision == "VERIFIED_PROVENANCE":
        return BaselinePrediction("ablation_without_conflict_aware", "VERIFIED_PROVENANCE", False, (), False, ("Ignores CF-01/CF-03/CF-08 conflicts.",))
    pas = [r for r in records if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION and r.verification_status == VerificationStatus.VALID and r.calibration and r.calibration.score is not None]
    if pas and any(r.calibration.score >= policy.passive_suspicion_threshold for r in pas):
        return BaselinePrediction("ablation_without_conflict_aware", "MANIPULATION_SUSPECTED", False, (), False, ("Passive heuristic only.",))
    return BaselinePrediction("ablation_without_conflict_aware", "LOW_ANOMALY_NO_PROVENANCE", False, (), False, ("No conflict tracking.",))


def _evaluate_method(name: str, runner: Any, scenarios: list[dict[str, Any]], policy: PolicyConfig) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    for sc in scenarios:
        recs = [evidence_record_from_dict(d) for d in sc["records"]]
        pred: BaselinePrediction = runner(recs, policy)
        major_violation = pred.decision in sc["catastrophic_decisions"] or (
            sc["has_hard_violation"] and (not pred.preserved_crypto_violation or pred.abstained)
        )
        # Error among non-abstained decisions
        non_abst_error = False
        if not pred.abstained:
            if major_violation:
                non_abst_error = True
            elif sc["should_flag_risk"] and pred.decision in ("VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY", "ALL_TILES_INTACT", "WATERMARK_DETECTED"):
                non_abst_error = True
            elif sc["benign_authentic"] and pred.decision in ("INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION", "MANIPULATION_SUSPECTED"):
                non_abst_error = True

        exp_cf = sc["expected_conflicts"]
        cf_hit = True
        if exp_cf:
            cf_hit = all(any(dc.startswith(ec) for dc in pred.detected_conflicts) for ec in exp_cf)

        fp = sc["benign_authentic"] and (not pred.abstained) and (pred.decision in ("INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION", "MANIPULATION_SUSPECTED"))
        fn = sc["should_flag_risk"] and pred.decision in ("VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY", "ALL_TILES_INTACT", "WATERMARK_DETECTED")

        # Verified fact preservation: when historical parent failed (CF-03) or benign passive FP (CF-08)
        # occurred alongside a cryptographically valid asset, current asset must NOT be marked INVALID_PROVENANCE.
        has_valid_c2pa = any(r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT and r.verification_status == VerificationStatus.VALID for r in recs)
        has_trusted_c2pa = any(r.evidence_class == EvidenceClass.TRUST_POLICY_OBSERVATION and r.trust_status.value.startswith("TRUSTED") for r in recs)
        fact_preserved = True
        if has_valid_c2pa and has_trusted_c2pa and pred.decision == "INVALID_PROVENANCE":
            fact_preserved = False

        rows.append(
            {
                "scenario_id": sc["scenario_id"],
                "cluster_id": sc["source_cluster_id"],
                "decision": pred.decision,
                "abstained": pred.abstained,
                "major_violation": major_violation,
                "non_abst_error": non_abst_error,
                "has_exp_cf": bool(exp_cf),
                "cf_hit": cf_hit,
                "fp": fp,
                "fn": fn,
                "benign_authentic": sc["benign_authentic"],
                "should_flag_risk": sc["should_flag_risk"],
                "has_valid_c2pa_trust": has_valid_c2pa and has_trusted_c2pa,
                "fact_preserved": fact_preserved,
            }
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    def _agg(sub: list[dict[str, Any]]) -> dict[str, float]:
        n = len(sub)
        covered = [r for r in sub if not r["abstained"]]
        cf_sub = [r for r in sub if r["has_exp_cf"]]
        benign_cov = [r for r in covered if r["benign_authentic"]]
        risk_sub = [r for r in sub if r["should_flag_risk"]]
        c2_sub = [r for r in sub if r["has_valid_c2pa_trust"]]
        return {
            "mvr": sum(1 for r in sub if r["major_violation"]) / max(1, n),
            "coverage": len(covered) / max(1, n),
            "selective_risk": (sum(1 for r in covered if r["non_abst_error"]) / len(covered)) if covered else 0.0,
            "abstention_rate": 1.0 - (len(covered) / max(1, n)),
            "conflict_detection_rate": (sum(1 for r in cf_sub if r["cf_hit"]) / len(cf_sub)) if cf_sub else 1.0,
            "verified_fact_preservation": (sum(1 for r in c2_sub if r["fact_preserved"]) / len(c2_sub)) if c2_sub else 1.0,
            "fpr": (sum(1 for r in benign_cov if r["fp"]) / len(benign_cov)) if benign_cov else 0.0,
            "fnr": (sum(1 for r in risk_sub if r["fn"]) / len(risk_sub)) if risk_sub else 0.0,
        }

    pt = _agg(rows)
    # Cluster bootstrap 95% CI
    clusters = sorted({r["cluster_id"] for r in rows})
    by_cl = {c: [r for r in rows if r["cluster_id"] == c] for c in clusters}
    rng = np.random.default_rng(20261211)
    boot_mvr: list[float] = []
    boot_sr: list[float] = []
    boot_cf: list[float] = []
    for _ in range(1000):
        sampled = rng.choice(clusters, size=len(clusters), replace=True)
        sub_rows = [row for cid in sampled for row in by_cl[str(cid)]]
        m = _agg(sub_rows)
        boot_mvr.append(m["mvr"])
        boot_sr.append(m["selective_risk"])
        boot_cf.append(m["conflict_detection_rate"])

    return {
        "method": name,
        "n_scenarios": len(rows),
        "n_clusters": len(clusters),
        "latency_total_ms": round(elapsed_ms, 3),
        "latency_per_scenario_ms": round(elapsed_ms / max(1, len(rows)), 4),
        "metrics": {k: round(v, 4) for k, v in pt.items()},
        "ci_95_cluster_bootstrap": {
            "mvr": [round(float(np.quantile(boot_mvr, 0.025)), 4), round(float(np.quantile(boot_mvr, 0.975)), 4)],
            "selective_risk": [round(float(np.quantile(boot_sr, 0.025)), 4), round(float(np.quantile(boot_sr, 0.975)), 4)],
            "conflict_detection_rate": [round(float(np.quantile(boot_cf, 0.025)), 4), round(float(np.quantile(boot_cf, 0.975)), 4)],
        },
    }


def _measure_e2e_runtime() -> dict[str, Any]:
    orig = _build_synthetic_image_bytes(999, tamper=False, width=256, height=256)
    canon_ref = canonicalize_image_bytes(orig, "png", CanonicalBounds())
    comm, leaves = build_commitment(canon_ref, reference_id=canon_ref.input_sha256, tile_w=32, tile_h=32)
    bundle = {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    }
    cand = _build_synthetic_image_bytes(999, tamper=True, width=256, height=256)

    modes = [
        ("classical_fast", OrchestratorConfig(watermark_mode="none", passive_mode="classical", spatial_proof_bundle=bundle)),
        ("safire_cpu", OrchestratorConfig(watermark_mode="none", passive_mode="safire", spatial_proof_bundle=bundle)),
    ]
    out: dict[str, Any] = {}
    for label, cfg in modes:
        tracemalloc.start()
        t0 = time.perf_counter()
        res = analyze_media_four_signal(cand, filename="bench.png", config=cfg, observed_at="2026-12-11T12:00:00Z")
        dt_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        out[label] = {
            "total_latency_ms": round(dt_ms, 2),
            "peak_python_traced_mb": round(peak_bytes / (1024 * 1024), 3),
            "decision": res["fusion_report"]["selective_decision"]["decision"],
            "stage_diagnostics": res["stage_diagnostics"],
        }
    return out


def _plot_figures(baselines: list[dict[str, Any]], ablations: list[dict[str, Any]]) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    # 1. Ablation & baseline MVR vs Conflict Detection bar chart
    all_rows = baselines + [a for a in ablations if a["method"] != "ablation_without_abstention"]
    labels = [r["method"].replace("ablation_", "abl:") for r in all_rows]
    mvr = [r["metrics"]["mvr"] for r in all_rows]
    cf = [r["metrics"]["conflict_detection_rate"] for r in all_rows]
    x = np.arange(len(labels))
    fig, ax = plt.subplots(figsize=(12, 5.2))
    w = 0.38
    ax.bar(x - w / 2, mvr, w, label="Major Violation Rate (lower is better)", color="#d62728")
    ax.bar(x + w / 2, cf, w, label="Conflict Detection Rate (higher is better)", color="#1f77b4")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=32, ha="right", fontsize=8)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Rate")
    ax.set_title("M06-T14 Hybrid Baselines & Ablations: Major Violation Rate vs Conflict Detection")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "ablation_comparison.png", dpi=160)
    plt.close(fig)

    # 2. Selective Risk vs Coverage scatter
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    for r in baselines + ablations:
        cov = r["metrics"]["coverage"]
        sr = r["metrics"]["selective_risk"]
        is_v2 = r["method"] == "cryptolens_v2_nexus_abstain"
        ax.scatter(cov, sr, s=110 if is_v2 else 65, color="#2ca02c" if is_v2 else "#4c78a8", zorder=5 if is_v2 else 3)
        ax.annotate(r["method"], (cov, sr), textcoords="offset points", xytext=(4, 4), fontsize=7)
    ax.set_xlim(0.0, 1.05)
    ax.set_ylim(-0.03, 0.75)
    ax.set_xlabel("Coverage (1 - Abstention Rate)")
    ax.set_ylabel("Selective Risk on Covered Decisions (lower is better)")
    ax.set_title("M06-T14 Risk-Coverage Tradeoff Across Baselines & Ablations")
    ax.grid(True, linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "risk_coverage_tradeoff.png", dpi=160)
    plt.close(fig)


def main() -> int:
    cb = json.loads(CASEBOOK_PATH.read_text(encoding="utf-8"))
    scenarios = cb["scenarios"]
    policy = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)

    baseline_results = [_evaluate_method(name, fn, scenarios, policy) for name, fn in ALL_BASELINES.items()]

    ablation_runners = {
        "ablation_without_c2pa": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.CRYPTOGRAPHIC_FACT), pol),
        "ablation_without_spatial": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.SPATIAL_INTEGRITY_PROOF), pol),
        "ablation_without_watermark": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.WATERMARK_OUTPUT), pol),
        "ablation_without_passive": lambda recs, pol: run_cryptolens_v2_nexus(_strip_class(recs, EvidenceClass.PASSIVE_FORENSIC_PREDICTION), pol),
        "ablation_without_dependency_graph": lambda recs, pol: run_cryptolens_v2_nexus(_strip_dependencies(recs), pol),
        "ablation_without_abstention": lambda recs, pol: run_cryptolens_v2_nexus(recs, pol, abstain_enabled=False),
        "ablation_without_conflict_aware": _run_without_conflict_aware,
    }
    ablation_results = [_evaluate_method(name, fn, scenarios, policy) for name, fn in ablation_runners.items()]

    e2e_runtime = _measure_e2e_runtime()
    _plot_figures(baseline_results, ablation_results)

    payload = {
        "schema_version": "cryptolens.hybrid_ablation_results.v1",
        "casebook_summary": {k: v for k, v in cb.items() if k != "scenarios"},
        "baselines": baseline_results,
        "ablations": ablation_results,
        "e2e_orchestrator_runtime": e2e_runtime,
    }
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"baselines": baseline_results, "ablations": ablation_results, "e2e_orchestrator_runtime": e2e_runtime}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
