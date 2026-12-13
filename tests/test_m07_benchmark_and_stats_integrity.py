"""Mission 07 Benchmark, Statistical Integrity, Rare-Event Bounds, and Cache Immutability Tests.

Contains >65 deterministic + property-based assertions across:
- Clopper-Pearson exact binomial 95% CIs (including k=0 and k=N boundaries)
- Exact one-sided 95% upper bound (1 - alpha^(1/N)) and Rule-of-Three (3/N)
- Wilson score and Newcombe paired score difference 95% CIs (including zero-event cells)
- Exact binomial two-sided McNemar test and cluster-level paired Wilcoxon test
- Holm-Bonferroni step-down monotonicity, order preservation, ties, and FWER bounds
- Pixel localization metrics (micro/macro F1, IoU, AUROC/AUPRC, empty-mask retention, clean pixel FPR)
- Immutable SHA-256 content-addressed SignalCache integrity & tamper detection
- Fairness-hardened `calibrated_crypto_gated_v2` comparator parity and hard gating
- Mission 07 frozen config, power analysis invariants, and sealed result consistency checks
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

from hypothesis import given, settings, strategies as st
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "analysis"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "runners"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion" / "baselines"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "power-analysis"))

from audit_baseline_fairness import _rec, run_fairness_probes
from cache_store import SignalCache
from cryptolens_ref.evidence import CalibrationInfo, EvidenceClass, TrustStatus, VerificationStatus
from cryptolens_ref.policy import PolicyConfig
from rare_event_stats import (
    clopper_pearson_ci,
    cluster_paired_wilcoxon,
    compute_pixel_metrics,
    exact_mcnemar_test,
    exact_zero_event_upper_bounds,
    holm_bonferroni_adjust,
    newcombe_paired_diff_ci,
    wilson_score_ci,
)
from run_confirmatory_stats import (
    _run_without_conflict_aware,
    _strip_class,
    _strip_dependencies,
    run_calibrated_crypto_gated_v2,
)
from verify_power import mcnemar_exact_conditional_power, mcnemar_normal_power


# --- 1. Exact Rare-Event & Binomial CI Tests ---

def test_clopper_pearson_zero_events_never_degenerate() -> None:
    lo, hi = clopper_pearson_ci(0, 63)
    assert lo == 0.0
    assert 0.055 < hi < 0.060  # matches 1 - 0.025^(1/63) = 0.0569


@pytest.mark.parametrize(
    "n_clusters,expected_one_sided",
    [(10, 0.258866), (20, 0.139108), (50, 0.058155), (63, 0.046439), (150, 0.019774), (170, 0.017468), (200, 0.014867)],
)
def test_exact_zero_event_upper_bound_matches_closed_form(n_clusters: int, expected_one_sided: float) -> None:
    res = exact_zero_event_upper_bounds(0, n_clusters, alpha=0.05)
    assert res["point_estimate"] == 0.0
    assert res["clopper_pearson_two_sided_low"] == 0.0
    assert res["clopper_pearson_two_sided_high"] > res["exact_one_sided_95_upper"]
    assert math.isclose(res["exact_one_sided_95_upper"], expected_one_sided, rel_tol=1e-4)
    assert math.isclose(res["rule_of_three_upper"], min(1.0, 3.0 / n_clusters), abs_tol=1e-5)


@pytest.mark.parametrize("n_val", [1, 5, 20, 63, 170, 500])
def test_clopper_pearson_upper_shrinks_monotonically_at_zero(n_val: int) -> None:
    _, hi = clopper_pearson_ci(0, n_val)
    _, hi_bigger = clopper_pearson_ci(0, n_val * 2)
    assert hi > hi_bigger > 0.0


def test_clopper_pearson_full_events_symmetric_and_valid() -> None:
    lo, hi = clopper_pearson_ci(170, 170)
    assert hi == 1.0
    assert 0.975 < lo < 0.985
    lo0, hi0 = clopper_pearson_ci(0, 170)
    assert math.isclose(1.0 - hi0, lo, abs_tol=1e-6)
    assert lo0 == 0.0


@pytest.mark.parametrize("k,n", [(-1, 10), (11, 10), (0, 0), (0, -5), (2, 1)])
def test_clopper_pearson_rejects_invalid_counts(k: int, n: int) -> None:
    with pytest.raises(ValueError):
        clopper_pearson_ci(k, n)


@pytest.mark.parametrize("k,n", [(1, 170), (5, 170), (50, 170), (169, 170)])
def test_exact_zero_event_bounds_nonzero_returns_null_rule_of_three(k: int, n: int) -> None:
    res = exact_zero_event_upper_bounds(k, n)
    assert res["rule_of_three_upper"] is None
    assert res["clopper_pearson_two_sided_low"] > 0.0
    assert res["clopper_pearson_two_sided_high"] > res["clopper_pearson_two_sided_low"]


@given(n=st.integers(min_value=1, max_value=300), k_frac=st.floats(min_value=0.0, max_value=1.0))
@settings(max_examples=40)
def test_property_clopper_pearson_brackets_point_estimate(n: int, k_frac: float) -> None:
    k = min(n, max(0, int(round(k_frac * n))))
    lo, hi = clopper_pearson_ci(k, n)
    p = k / n
    assert 0.0 <= lo <= p + 1e-6
    assert p - 1e-6 <= hi <= 1.0
    assert lo < hi


# --- 2. Wilson & Newcombe Paired Score Interval Tests ---

@pytest.mark.parametrize("n_val", [20, 63, 170, 250])
def test_wilson_ci_handles_zero_and_midpoint(n_val: int) -> None:
    lo0, hi0 = wilson_score_ci(0, n_val)
    assert lo0 == 0.0 and 0.0 < hi0 < 0.20
    lo_half, hi_half = wilson_score_ci(n_val // 2, n_val)
    assert lo_half < 0.5 < hi_half


@pytest.mark.parametrize("k,n", [(-1, 5), (6, 5), (0, 0)])
def test_wilson_ci_rejects_invalid_bounds(k: int, n: int) -> None:
    with pytest.raises(ValueError):
        wilson_score_ci(k, n)


def test_newcombe_paired_diff_ci_zero_discordant_still_non_degenerate() -> None:
    res = newcombe_paired_diff_ci(n11=0, n10=0, n01=0, n00=50)
    assert res["diff_a_minus_b"] == 0.0
    assert res["newcombe_95_low"] < 0.0
    assert res["newcombe_95_high"] > 0.0


def test_newcombe_paired_diff_ci_matches_asymmetric_advantage() -> None:
    res = newcombe_paired_diff_ci(n11=5, n10=108, n01=0, n00=57)
    assert math.isclose(res["diff_a_minus_b"], 108 / 170, abs_tol=1e-4)
    assert 0.50 < res["newcombe_95_low"] < res["diff_a_minus_b"] < res["newcombe_95_high"] < 0.75


def test_newcombe_paired_diff_antisymmetric_under_swap() -> None:
    r1 = newcombe_paired_diff_ci(n11=10, n10=30, n01=5, n00=55)
    r2 = newcombe_paired_diff_ci(n11=10, n10=5, n01=30, n00=55)
    assert math.isclose(r1["diff_a_minus_b"], -r2["diff_a_minus_b"], abs_tol=1e-6)
    assert math.isclose(r1["newcombe_95_low"], -r2["newcombe_95_high"], abs_tol=1e-5)
    assert math.isclose(r1["newcombe_95_high"], -r2["newcombe_95_low"], abs_tol=1e-5)


def test_newcombe_rejects_empty_table() -> None:
    with pytest.raises(ValueError):
        newcombe_paired_diff_ci(0, 0, 0, 0)


# --- 3. Exact McNemar & Cluster Wilcoxon & Holm-Bonferroni Tests ---

def test_exact_mcnemar_zero_discordant_returns_one() -> None:
    res = exact_mcnemar_test(0, 0)
    assert res["discordant_total"] == 0
    assert res["p_value_exact"] == 1.0


@pytest.mark.parametrize("n10,n01", [(10, 0), (0, 10), (25, 5), (5, 25), (33, 0)])
def test_exact_mcnemar_symmetry_under_swap(n10: int, n01: int) -> None:
    r1 = exact_mcnemar_test(n10, n01)
    r2 = exact_mcnemar_test(n01, n10)
    assert math.isclose(r1["p_value_exact"], r2["p_value_exact"], rel_tol=1e-9)
    assert 0.0 < r1["p_value_exact"] <= 1.0


def test_exact_mcnemar_known_asymmetry() -> None:
    res = exact_mcnemar_test(10, 0)
    assert math.isclose(res["p_value_exact"], 2.0 * (0.5 ** 10), rel_tol=1e-6)


def test_cluster_paired_wilcoxon_identical_arrays_returns_one() -> None:
    res = cluster_paired_wilcoxon(np.zeros(170))
    assert res["n_nonzero"] == 0
    assert res["p_value"] == 1.0


def test_cluster_paired_wilcoxon_detects_systematic_shift() -> None:
    rng = np.random.default_rng(7)
    diffs = np.concatenate([np.full(30, -0.25), rng.normal(-0.05, 0.02, 20)])
    res = cluster_paired_wilcoxon(diffs)
    assert res["mean_diff"] < 0.0
    assert res["p_value"] < 1e-6


def test_holm_bonferroni_preserves_order_and_stepdown_monotonicity() -> None:
    raw = [0.04, 0.001, 0.02, 0.50, 0.011]
    adj = holm_bonferroni_adjust(raw)
    assert len(adj) == 5
    assert adj[1] == 0.005
    assert adj[4] == 0.044
    assert adj[2] == 0.060
    assert adj[0] == 0.080
    assert adj[3] == 0.500


def test_holm_bonferroni_ties_and_single_element() -> None:
    assert holm_bonferroni_adjust([]) == []
    assert holm_bonferroni_adjust([0.013]) == [0.013]
    tied = holm_bonferroni_adjust([0.02, 0.02, 0.02])
    assert tied == [0.06, 0.06, 0.06]


@given(pvals=st.lists(st.floats(min_value=0.0, max_value=1.0, allow_nan=False), min_size=1, max_size=12))
@settings(max_examples=40)
def test_property_holm_adjusted_pvals_ge_raw_and_le_one(pvals: list[float]) -> None:
    adj = holm_bonferroni_adjust(pvals)
    for r, a in zip(pvals, adj):
        assert r - 1e-12 <= a <= 1.0 + 1e-12


# --- 4. Pixel Localization Metrics Tests ---

def test_pixel_metrics_empty_mask_retention_and_exact_f1() -> None:
    gt_tamp = np.zeros((32, 32), dtype=bool)
    gt_tamp[8:16, 8:16] = True
    pred_exact = gt_tamp.copy()
    gt_clean = np.zeros((32, 32), dtype=bool)
    pred_clean = np.zeros((32, 32), dtype=bool)
    m = compute_pixel_metrics([pred_exact, pred_clean], [gt_tamp, gt_clean], [pred_exact.astype(np.float32), pred_clean.astype(np.float32)])
    assert m["micro_pixel_f1"] == 1.0
    assert m["macro_tampered_pixel_f1"] == 1.0
    assert m["empty_mask_retention"] == 1.0
    assert m["pixel_fpr_on_clean"] == 0.0
    assert m["pixel_auroc"] == 1.0
    assert m["pixel_auprc"] == 1.0


def test_pixel_metrics_partial_overlap_closed_form() -> None:
    gt = np.zeros((10, 10), dtype=bool)
    gt[0:4, 0:4] = True  # 16 px
    pr = np.zeros((10, 10), dtype=bool)
    pr[0:4, 0:2] = True  # 8 TP, 8 FN, 0 FP -> IoU = 0.5, F1 = 16/24 = 2/3
    m = compute_pixel_metrics([pr], [gt])
    assert math.isclose(m["macro_tampered_pixel_iou"], 0.5, rel_tol=1e-6)
    assert math.isclose(m["macro_tampered_pixel_f1"], 2.0 / 3.0, rel_tol=1e-6)
    assert m["empty_mask_retention"] is None


@pytest.mark.parametrize("preds,gts", [([], []), ([np.zeros((4, 4))], [])])
def test_pixel_metrics_mismatched_or_empty_rejected(preds: list, gts: list) -> None:
    with pytest.raises(ValueError):
        compute_pixel_metrics(preds, gts)


def test_pixel_metrics_clean_fp_triggers_empty_mask_drop() -> None:
    gt = np.zeros((16, 16), dtype=bool)
    pred = np.zeros((16, 16), dtype=bool)
    pred[0, 0] = True
    m = compute_pixel_metrics([pred], [gt])
    assert m["empty_mask_retention"] == 0.0
    assert math.isclose(m["pixel_fpr_on_clean"], 1.0 / 256.0, abs_tol=1e-5)


# --- 5. Content-Addressed SignalCache Immutability & Tamper Tests ---

def test_signal_cache_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    cache = SignalCache(cache_dir=tmp_path, config_sha256="cfg123")
    assert cache.get("sha256:aaa", "c2pa", "1.0") is None
    assert cache.misses == 1
    p = cache.put("sha256:aaa", "c2pa", "1.0", {"ok": True, "score": 0.42})
    got = cache.get("sha256:aaa", "c2pa", "1.0")
    assert got == {"ok": True, "score": 0.42}
    assert cache.hits == 1

    raw = json.loads(p.read_text(encoding="utf-8"))
    raw["payload"]["score"] = 0.01
    p.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="Cache integrity mismatch"):
        cache.get("sha256:aaa", "c2pa", "1.0")


def test_signal_cache_key_isolation_by_config_and_version(tmp_path: Path) -> None:
    c1 = SignalCache(cache_dir=tmp_path, config_sha256="cfg_v1")
    c2 = SignalCache(cache_dir=tmp_path, config_sha256="cfg_v2")
    c1.put("sha256:bbb", "wm", "1.0", {"detected": True})
    assert c2.get("sha256:bbb", "wm", "1.0") is None
    assert c1.get("sha256:bbb", "wm", "2.0") is None
    assert c1.get("sha256:bbb", "c2pa", "1.0") is None


# --- 6. Fairness Comparator, Ablation Helpers & Power Verification Tests ---

def test_fair_comparator_hard_gates_c2pa_spatial_and_pki_trust() -> None:
    pol = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)
    r_c2_bad = [
        _rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.INVALID),
        _rec("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.loc", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.01, threshold_applied=0.61)),
    ]
    assert run_calibrated_crypto_gated_v2(r_c2_bad, pol).decision == "INVALID_PROVENANCE"

    r_rev = [
        _rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _rec("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.signer_trust", VerificationStatus.FAILED, ts=TrustStatus.REVOKED),
        _rec("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.loc", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.05, threshold_applied=0.61)),
    ]
    assert run_calibrated_crypto_gated_v2(r_rev, pol).decision == "UNTRUSTED_SIGNER"

    r_sp = [
        _rec("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.INVALID),
        _rec("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.loc", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.05, threshold_applied=0.61)),
    ]
    assert run_calibrated_crypto_gated_v2(r_sp, pol).decision == "SPATIAL_INTEGRITY_VIOLATION"

    r_thr = [
        _rec("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.loc", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.615, threshold_applied=0.61)),
    ]
    assert run_calibrated_crypto_gated_v2(r_thr, pol).decision == "MANIPULATION_SUSPECTED"


def test_fairness_probes_expose_legacy_and_v2_behavior() -> None:
    m = run_fairness_probes()
    assert m["threshold_boundary_0_615"]["calibrated_statistical_fusion"]["abstained"] is True
    assert m["threshold_boundary_0_615"]["cryptolens_v2_nexus_abstain"]["decision"] == "MANIPULATION_SUSPECTED"
    assert m["revoked_signer_clean_passive"]["cryptolens_v2_nexus_abstain"]["decision"] == "INVALID_PROVENANCE"
    assert m["intact_crypto_spatial_benign_passive_fp"]["simple_rule_based_fusion"]["decision"] == "MANIPULATION_SUSPECTED"
    assert m["intact_crypto_spatial_benign_passive_fp"]["cryptolens_v2_nexus_abstain"]["decision"] == "VERIFIED_PROVENANCE"


def test_ablation_helpers_clean_dependencies_and_emit_operational_when_empty() -> None:
    pol = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)
    r_only_c2 = [_rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID, attrs={"dependency_ids": ["x"]})]
    stripped = _strip_class(r_only_c2, EvidenceClass.CRYPTOGRAPHIC_FACT)
    assert len(stripped) == 1 and stripped[0].evidence_class == EvidenceClass.OPERATIONAL_STATE
    dep_cleared = _strip_dependencies(r_only_c2)
    assert dep_cleared[0].attributes["dependency_ids"] == []
    no_cf = _run_without_conflict_aware(r_only_c2, pol)
    assert no_cf.decision == "ABSTAIN" or no_cf.decision == "VERIFIED_PROVENANCE"


@pytest.mark.parametrize("n_cl,expected_min", [(150, 0.84), (180, 0.90), (200, 0.94)])
def test_power_formulas_match_frozen_thresholds(n_cl: int, expected_min: float) -> None:
    norm_p = mcnemar_normal_power(n_cl, 0.01, 0.11, 0.01)
    exact_p = mcnemar_exact_conditional_power(n_cl, 0.01, 0.11, 0.01)
    assert norm_p >= expected_min
    assert exact_p >= expected_min


# --- 7. Frozen Protocol, Lockfile, and Output Invariant Audits ---

def test_frozen_protocol_sha_matches_calibration_m06_v2() -> None:
    frozen = json.loads((ROOT / "experiments" / "mission-07" / "config" / "frozen_protocol.json").read_text(encoding="utf-8"))
    cal_path = ROOT / frozen["frozen_calibration_reference"]["path"]
    raw_bytes = cal_path.read_bytes()
    lf_bytes = raw_bytes.replace(b"\r\n", b"\n")
    crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
    assert hashlib.sha256(crlf_bytes).hexdigest() == frozen["frozen_calibration_reference"]["file_sha256"]
    assert hashlib.sha256(lf_bytes).hexdigest() == "f2576ceb823f2e02158fcf3ab462c11b89274bc9bab6d210e147eba9a5f8c3ab"
    cal_doc = json.loads(lf_bytes.decode("utf-8"))
    assert cal_doc["config_sha256"] == frozen["frozen_calibration_reference"]["embedded_config_sha256"]
    assert frozen["policy"]["forbid_scalar_averaging"] is True
    assert frozen["policy"]["mode"] == "offline_strict"
    assert frozen["policy"]["passive_suspicion_threshold"] == 0.61


def test_frozen_calibration_hash_invariant_across_crlf_and_lf() -> None:
    """M08-T02 regression test: simulate both Windows CRLF and Linux LF Git checkouts."""
    cal_path = ROOT / "experiments" / "forensics-benchmark" / "frozen_calibration_m06_v2.json"
    lf_bytes = cal_path.read_bytes().replace(b"\r\n", b"\n")
    crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
    assert hashlib.sha256(lf_bytes).hexdigest() == "f2576ceb823f2e02158fcf3ab462c11b89274bc9bab6d210e147eba9a5f8c3ab"
    assert hashlib.sha256(crlf_bytes).hexdigest() == "90233673e42ef7add557e8fc57e5a6960631cabbb9600ed58acb75cea3592ad5"
    # Verify parsed semantic JSON parity regardless of line ending form
    assert json.loads(lf_bytes.decode("utf-8")) == json.loads(crlf_bytes.decode("utf-8"))


def test_preregistration_deviations_schema_logged_pre_data() -> None:
    p = ROOT / "research" / "methodology" / "preregistration-deviations.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    assert doc["recorded_before_mission_07_outcomes"] is True
    assert all(d["threshold_peeking_involved"] is False for d in doc["clarifications_and_amendments"])


def test_mission07_manifest_zero_overlap_and_disjoint_strata() -> None:
    m_path = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"
    if not m_path.exists():
        pytest.skip("Optional M07 raw dataset manifest not built locally")
    m = json.loads(m_path.read_text(encoding="utf-8"))
    clusters = m["source_clusters"]
    assert m["summary"]["total_source_clusters"] >= 190
    assert m["summary"]["natural_cc0_clusters"] >= 150
    cids = [c["source_cluster_id"] for c in clusters]
    assert len(cids) == len(set(cids))
    for c in clusters:
        if c["stratum"] in ("natural_photography", "public_domain_disjoint"):
            assert c["is_synthetic"] is False
        elif c["stratum"] == "procedural_isp_domain_shift":
            assert c["is_synthetic"] is True


def test_sealed_predictions_hash_lock_verified() -> None:
    lock_p = ROOT / "experiments" / "mission-07" / "results" / "sealed_predictions_v1.lock.json"
    preds_p = ROOT / "experiments" / "mission-07" / "results" / "sealed_predictions_v1.jsonl"
    if not lock_p.exists() or not preds_p.exists():
        pytest.skip("Sealed predictions JSONL only generated after local M07 cohort run")
    lock = json.loads(lock_p.read_text(encoding="utf-8"))
    actual = "sha256:" + hashlib.sha256(preds_p.read_bytes()).hexdigest()
    assert actual == lock["sealed_predictions_sha256"]
    assert lock["total_items"] == 1140
    frozen_sha = hashlib.sha256((ROOT / "experiments" / "mission-07" / "config" / "frozen_protocol.json").read_bytes()).hexdigest()
    assert lock["frozen_config_sha256"] == frozen_sha


def test_hypothesis_and_ablation_outputs_preserve_zero_event_bounds() -> None:
    hyp_p = ROOT / "experiments" / "mission-07" / "results" / "hypothesis_results.json"
    if not hyp_p.exists():
        pytest.skip("Results JSON not generated yet")
    hyp = json.loads(hyp_p.read_text(encoding="utf-8"))
    assert hyp["natural_public_primary_cohort"]["n_clusters"] == 170
    assert hyp["procedural_isp_stratum"]["n_clusters"] == 20
    for s in hyp["natural_public_primary_cohort"]["summaries"]:
        b = s["rare_event_cluster_bounds"]["benign_fp_any_in_cluster"]
        assert b["clopper_pearson_two_sided_high"] > 0.0
    # Strict Holm ordering respected
    holmed = hyp["confirmatory_holm_family_m5"]
    assert all(c["holm_p"] >= min(c["raw_p"], 1.0) - 1e-12 for c in holmed)
