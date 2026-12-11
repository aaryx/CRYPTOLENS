"""M06-T16 Security, Fuzz-Boundary, Zero-Egress & Mutation-Defense Audit Tests."""

from __future__ import annotations

import io
import socket
import sys
from pathlib import Path

import numpy as np
from PIL import Image
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.dependency_graph import MAX_GRAPH_EDGES, MAX_GRAPH_NODES, analyze_evidence_dependencies
from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.fusion_v2 import reconcile_v2
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal
from cryptolens_ref.policy import PolicyConfig

NOW = "2026-12-11T15:10:00Z"
ASSET = "sha256:" + "ab" * 32
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="pytest-sec")


def _r(
    eid: str,
    ec: EvidenceClass,
    vs: VerificationStatus,
    ts: TrustStatus = TrustStatus.NOT_APPLICABLE,
    *,
    cal: CalibrationInfo | None = None,
    attrs: dict | None = None,
    region: SubjectRegion | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="sec-audit",
        evidence_class=ec,
        claim_type=f"sec.{ec.value.lower()}",
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vs,
        trust_status=ts,
        observed_at=NOW,
        algorithm_version="sec-1.0",
        calibration=cal,
        failure_reason=None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Security boundary audit record."],
        attributes=attrs or {},
    )


def test_dependency_graph_rejects_node_and_edge_exhaustion():
    too_many_nodes = [_r(f"n-{i:04d}", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID) for i in range(MAX_GRAPH_NODES + 1)]
    with pytest.raises(ValueError, match="MAX_GRAPH_NODES"):
        analyze_evidence_dependencies(too_many_nodes)

    base = [_r(f"e-{i:03d}", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID) for i in range(30)]
    dense = [
        _r(
            f"d-{i:03d}",
            EvidenceClass.OPERATIONAL_STATE,
            VerificationStatus.VALID,
            attrs={"dependency_ids": [f"e-{j:03d}" for j in range(30)]},
        )
        for i in range(20)  # 600 edges > 512
    ]
    with pytest.raises(ValueError, match="MAX_GRAPH_EDGES"):
        analyze_evidence_dependencies(base + dense)


def test_dependency_graph_rejects_self_loop_and_non_list_attrs_and_missing_parent():
    r1 = _r("r1", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID, attrs={"dependency_ids": ["r1", "missing-id"]})
    r2 = _r("r2", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID, attrs={"dependency_ids": "not-a-list"})
    r3 = _r("r3", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID, attrs={"shared_anchor_id": "anchor-xyz"})
    r4 = _r("r4", EvidenceClass.OPERATIONAL_STATE, VerificationStatus.VALID, attrs={"shared_anchor_id": "anchor-xyz"})
    dg = analyze_evidence_dependencies([r1, r2, r3, r4])
    assert "missing-id" in dg.missing_dependency_ids
    assert any("r1:" in x for x in dg.invalid_dependency_ids)
    assert any("non_list_dependency_ids" in x for x in dg.invalid_dependency_ids)
    assert "anchor:anchor-xyz" in dg.shared_ancestor_groups
    assert "r4" in dg.collapsed_duplicate_evidence
    assert "r3" not in dg.collapsed_duplicate_evidence


def test_dependency_graph_collapses_shared_manifest_and_model_family():
    m1 = _r("m1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID, attrs={"shared_manifest_id": "man-1"})
    m2 = _r("m2", EvidenceClass.SIGNER_ASSERTION, VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, attrs={"dependency_ids": ["m1"]})
    p1 = _r(
        "p1",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        VerificationStatus.VALID,
        cal=CalibrationInfo(True, True, score=0.80, threshold_applied=0.61),
        attrs={"model_family": "trufor"},
    )
    p2 = _r(
        "p2",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        VerificationStatus.VALID,
        cal=CalibrationInfo(True, True, score=0.79, threshold_applied=0.61),
        attrs={"model_family": "trufor"},
    )
    dg = analyze_evidence_dependencies([m1, m2, p1, p2])
    assert dg.independence_group_by_id["m2"] == "man-1"
    assert dg.independence_group_by_id["p1"] == dg.independence_group_by_id["p2"] == "model:trufor"
    assert set(dg.collapsed_duplicate_evidence) == {"m2", "p2"}

    # Pure multi-hop DAG chain WITHOUT shared_manifest_id exercises ancestor-root collapse (M06-PY-09)
    d1 = _r("dag-root", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID)
    d2 = _r("dag-mid", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, attrs={"dependency_ids": ["dag-root"]})
    d3 = _r("dag-leaf", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, attrs={"dependency_ids": ["dag-mid"]})
    dg_pure = analyze_evidence_dependencies([d1, d2, d3])
    assert dg_pure.independence_group_by_id["dag-mid"] == "dag:dag-root"
    assert dg_pure.independence_group_by_id["dag-leaf"] == "dag:dag-root"
    assert dg_pure.collapsed_duplicate_evidence == ["dag-mid"]


def test_calibration_rejects_nan_inf_and_non_unit_scores():
    for bad in (float("nan"), float("inf"), -0.01, 1.01):
        with pytest.raises(ValueError):
            CalibrationInfo(True, True, score=bad)


def test_wm_fpr_gate_and_uncalibrated_passive_abstention():
    pol = PolicyConfig(watermark_max_fpr=1e-3, passive_suspicion_threshold=0.61)
    # High empirical FPR watermark (0.04 > 0.001) cannot vote SUPPORTS on Belnap locator claim
    wm_high_fpr = _r(
        "w-badfpr",
        EvidenceClass.WATERMARK_OUTPUT,
        VerificationStatus.VALID,
        cal=CalibrationInfo(True, True, score=0.85, empirical_fpr=0.04),
        attrs={"watermark_state": "RECOVERED_AND_MATCHED_BY_LOCATOR"},
    )
    pas_uncal = _r(
        "p-uncal",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        VerificationStatus.VALID,
        cal=CalibrationInfo(True, False, score=0.95),
    )
    rep = reconcile_v2([wm_high_fpr, pas_uncal], pol)
    by_pred = {c["predicate"]: c for c in rep["claim_states"]}
    assert by_pred["WATERMARK_LOCATOR_RECOVERED"]["belnap_state"] == "NEITHER"
    assert by_pred["PASSIVE_VISUAL_ANOMALY"]["abstained_count"] == 1
    assert rep["selective_decision"]["abstention_triggered"] is True
    assert "PASSIVE_ABSTAINED_OR_UNRELIABLE" in rep["selective_decision"]["abstention_reasons"]


def test_unavailable_watermark_never_becomes_opposes():
    pol = PolicyConfig()
    wm_abs = _r("w-abs", EvidenceClass.WATERMARK_OUTPUT, VerificationStatus.UNAVAILABLE)
    rep = reconcile_v2([wm_abs], pol)
    by_pred = {c["predicate"]: c for c in rep["claim_states"]}
    assert by_pred["WATERMARK_LOCATOR_RECOVERED"]["belnap_state"] == "NEITHER"
    assert by_pred["WATERMARK_LOCATOR_RECOVERED"]["independent_oppose_count"] == 0


def test_expired_and_untrusted_signers_never_emit_verified_provenance():
    pol = PolicyConfig()
    for ts, vs in [(TrustStatus.EXPIRED, VerificationStatus.INDETERMINATE), (TrustStatus.UNTRUSTED, VerificationStatus.INVALID), (TrustStatus.REVOKED, VerificationStatus.INVALID)]:
        rep = reconcile_v2(
            [
                _r("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID),
                _r("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, vs, ts),
            ],
            pol,
        )
        assert rep["selective_decision"]["decision"] != "VERIFIED_PROVENANCE"
        if ts in (TrustStatus.EXPIRED, TrustStatus.UNTRUSTED):
            assert rep["selective_decision"]["decision"] == "UNTRUSTED_SIGNER"
        else:
            assert rep["selective_decision"]["decision"] == "INVALID_PROVENANCE"
        assert any(d["rule_code"] == "TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH" for d in rep["discrepancies"])


def test_ambiguous_wm_and_cf03_historical_separation_and_low_severity():
    pol = PolicyConfig()
    rep_amb = reconcile_v2(
        [_r("w-amb", EvidenceClass.WATERMARK_OUTPUT, VerificationStatus.INDETERMINATE, attrs={"watermark_state": "IDENTIFIER_AMBIGUOUS"})],
        pol,
    )
    assert rep_amb["selective_decision"]["decision"] == "ABSTAIN"
    assert "UNRESOLVED_AMBIGUOUS_WATERMARK_IDENTIFIER" in rep_amb["selective_decision"]["abstention_reasons"]

    # Historical parent fail + benign passive FP must not drop VERIFIED_BINDING to INVALID_PROVENANCE
    rep_hist = reconcile_v2(
        [
            _r("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID),
            _r("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
            _r("sp1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion("WHOLE_ASSET", reference_mode="FULL_LEAVES")),
            _r("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, cal=CalibrationInfo(True, True, score=0.82, threshold_applied=0.61), attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED"}),
        ],
        pol,
    )
    cf08 = [d for d in rep_hist["discrepancies"] if d["rule_code"].startswith("CF-08_")]
    assert cf08 and cf08[0]["is_logical_contradiction"] is False
    assert rep_hist["selective_decision"]["decision"] != "INVALID_PROVENANCE"


def test_violations_preserve_revoked_spatial_and_cf01_against_ood_abstention():
    pol = PolicyConfig()
    pas_ood = _r("p-ood", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.INDETERMINATE)

    # 1. Revoked signer + OOD -> must preserve REVOKED_SIGNER and NOT abstain (kills M06-PY-20)
    r_rev = reconcile_v2(
        [
            _r("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID),
            _r("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, VerificationStatus.INVALID, TrustStatus.REVOKED),
            pas_ood,
        ],
        pol,
    )
    assert "REVOKED_SIGNER" in r_rev["selective_decision"]["established_integrity_violations_preserved"]
    assert r_rev["selective_decision"]["decision"] == "INVALID_PROVENANCE"
    assert r_rev["selective_decision"]["abstention_triggered"] is False

    # 2. Spatial mismatch + OOD -> must preserve SPATIAL_VIOLATION_LOCALIZED and NOT abstain (kills M06-PY-21)
    r_sp = reconcile_v2(
        [
            _r(
                "sp1",
                EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                VerificationStatus.INVALID,
                TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                region=SubjectRegion("TILE_SET", tile_coords=((0, 1),), reference_mode="FULL_LEAVES"),
            ),
            pas_ood,
        ],
        pol,
    )
    assert "SPATIAL_VIOLATION_LOCALIZED" in r_sp["selective_decision"]["established_integrity_violations_preserved"]
    assert r_sp["selective_decision"]["decision"] == "SPATIAL_INTEGRITY_VIOLATION"
    assert r_sp["selective_decision"]["abstention_triggered"] is False

    # 3. CF-01 AI watermark clash + OOD -> must preserve CF-01 and BOTH_SUPPORTED_AND_OPPOSED (kills M06-PY-16 & M06-PY-22)
    r_cf01 = reconcile_v2(
        [
            _r("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID),
            _r("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
            _r("s1", EvidenceClass.SIGNER_ASSERTION, VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, attrs={"digital_source_type": "digitalCapture"}),
            _r("w1", EvidenceClass.WATERMARK_OUTPUT, VerificationStatus.VALID, cal=CalibrationInfo(True, True, score=0.92), attrs={"watermark_kind": "ai_generated", "watermark_state": "RECOVERED_AND_MATCHED_BY_LOCATOR"}),
            pas_ood,
        ],
        pol,
    )
    preds = {c["predicate"]: c for c in r_cf01["claim_states"]}
    assert preds["DECLARED_ORIGIN_HUMAN_CAPTURE"]["belnap_state"] == "BOTH_SUPPORTED_AND_OPPOSED"
    assert any(v.startswith("CF-01_") for v in r_cf01["selective_decision"]["established_integrity_violations_preserved"])
    assert r_cf01["selective_decision"]["decision"] == "CONFLICTING_EVIDENCE"
    assert r_cf01["selective_decision"]["abstention_triggered"] is False


def test_crypto_valid_without_trust_observation_never_verified_provenance():
    """Cryptographic signature math WITHOUT TrustPolicyObservation cannot earn VERIFIED_PROVENANCE."""
    rep = reconcile_v2([_r("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID)], PolicyConfig())
    assert rep["selective_decision"]["decision"] == "UNTRUSTED_SIGNER"


def test_cross_signal_discrepancy_and_elevated_passive_decisions():
    """CF-09 discrepancy escalates to CONFLICTING_EVIDENCE and elevated passive emits MANIPULATION_SUSPECTED."""
    pol = PolicyConfig()
    rep_cf09 = reconcile_v2(
        [
            _r("wm-bad", EvidenceClass.WATERMARK_OUTPUT, VerificationStatus.INVALID, attrs={"watermark_state": "CURRENT_ASSET_BINDING_MISMATCH"}),
            _r("pa-low", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, cal=CalibrationInfo(True, True, score=0.10, threshold_applied=0.61)),
        ],
        pol,
    )
    assert any(d["rule_code"].startswith("CF-09_") for d in rep_cf09["discrepancies"])
    assert rep_cf09["selective_decision"]["decision"] == "CONFLICTING_EVIDENCE"

    rep_man = reconcile_v2(
        [_r("pa-hi", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, cal=CalibrationInfo(True, True, score=0.88, threshold_applied=0.61), attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED"})],
        pol,
    )
    assert rep_man["selective_decision"]["decision"] == "MANIPULATION_SUSPECTED"


def test_orchestrator_zero_network_egress_canary(monkeypatch):
    def _deny_socket(*args, **kwargs):
        raise AssertionError("Unexpected network egress attempted during CRYPTOLENS offline orchestrator run")

    monkeypatch.setattr(socket, "create_connection", _deny_socket)
    monkeypatch.setattr(socket.socket, "connect", _deny_socket)

    rng = np.random.default_rng(777)
    arr = rng.integers(0, 255, size=(128, 128, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    res = analyze_media_four_signal(
        buf.getvalue(),
        filename="canary.png",
        config=OrchestratorConfig(watermark_mode="classical", passive_mode="classical"),
        observed_at=NOW,
    )
    assert res["fusion_report"]["policy_version"] == "1.0.0"
