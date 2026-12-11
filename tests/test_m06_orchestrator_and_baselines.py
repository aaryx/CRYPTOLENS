"""Tests for M06-T09 unified four-signal orchestrator and M06-T10 comparative baselines."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import numpy as np
from PIL import Image
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion" / "baselines"))

from comparative_baselines import (
    ALL_BASELINES,
    run_c2pa_only,
    run_calibrated_statistical_fusion,
    run_cryptolens_v1,
    run_cryptolens_v2_nexus,
    run_passive_only,
    run_simple_rule_fusion,
    run_spatial_only,
    run_watermark_only,
)
from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.spatial import CanonicalBounds, build_commitment, canonicalize_image_bytes

NOW = "2026-12-11T15:00:00Z"
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="pytest-m06")


def _png_bytes(seed: int, *, tamper: bool = False, width: int = 128, height: int = 128) -> bytes:
    rng = np.random.default_rng(seed)
    arr = rng.integers(30, 220, size=(height, width, 3), dtype=np.uint8)
    if tamper:
        arr[32:96, 32:96, :] = [240, 20, 20]
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def _rec(
    eid: str,
    ec: EvidenceClass,
    vs: VerificationStatus,
    ts: TrustStatus = TrustStatus.NOT_APPLICABLE,
    *,
    score: float | None = None,
    thresh: float | None = 0.61,
    attrs: dict | None = None,
) -> EvidenceRecord:
    cal = (
        CalibrationInfo(
            is_probabilistic=True,
            calibrated=True,
            score=score,
            threshold_applied=thresh,
            calibration_method="m06_test",
        )
        if score is not None
        else None
    )
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="pytest",
        evidence_class=ec,
        claim_type=f"test.{ec.value.lower()}",
        asset_id="sha256:" + "11" * 32,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vs,
        trust_status=ts,
        observed_at=NOW,
        algorithm_version="test-1.0",
        calibration=cal,
        failure_reason=None,
        supporting_artifact_hashes={"input": "sha256:" + "11" * 32},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Test fixture record."],
        attributes=attrs or {},
    )


def test_orchestrator_intact_vs_tampered_spatial_and_classical():
    ref = _png_bytes(101, tamper=False)
    cand_bad = _png_bytes(101, tamper=True)
    canon_ref = canonicalize_image_bytes(ref, "png", CanonicalBounds())
    comm, leaves = build_commitment(canon_ref, reference_id=canon_ref.input_sha256, tile_w=32, tile_h=32)
    bundle = {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    }
    cfg = OrchestratorConfig(watermark_mode="none", passive_mode="classical", spatial_proof_bundle=bundle)
    res_ok = analyze_media_four_signal(ref, filename="ok.png", config=cfg, observed_at=NOW)
    assert res_ok["schema_version"] == "cryptolens.orchestrator_result.v2"
    assert res_ok["stage_diagnostics"]["spatial"]["status"] == "ALL_TILES_INTACT"
    assert res_ok["fusion_report"]["selective_decision"]["decision"] in (
        "LOW_ANOMALY_NO_PROVENANCE",
        "CONFLICTING_EVIDENCE",
        "ABSTAIN",
    )

    res_bad = analyze_media_four_signal(cand_bad, filename="bad.png", config=cfg, observed_at=NOW)
    assert res_bad["stage_diagnostics"]["spatial"]["status"] == "SPATIAL_MISMATCH"
    assert res_bad["fusion_report"]["selective_decision"]["decision"] == "SPATIAL_INTEGRITY_VIOLATION"
    assert res_bad["fusion_report"]["selective_decision"]["abstention_triggered"] is False


def test_orchestrator_safire_e2e_inference():
    lock_file = ROOT / "models" / "model-lock.json"
    if not (ROOT / "models" / "forensics" / "safire_encoder_v1.onnx").exists():
        pytest.skip("Optional SAFIRE ONNX artifact absent locally")
    img = _png_bytes(202, tamper=True, width=256, height=256)
    cfg = OrchestratorConfig(watermark_mode="none", passive_mode="safire", model_lock_path=lock_file)
    res = analyze_media_four_signal(img, filename="safire.png", config=cfg, observed_at=NOW)
    assert res["stage_diagnostics"]["passive"]["mode"] == "safire"
    assert res["stage_diagnostics"]["passive"]["localization_status"] in (
        "PASSIVE_ANOMALY_OBSERVED",
        "PASSIVE_WITHIN_BASELINE",
        "INDETERMINATE_ABSTAINED",
    )


def test_casebook_v2_satisfies_safety_and_preserves_violations():
    cb_path = ROOT / "experiments" / "hybrid-fusion" / "adversarial_casebook_m06.json"
    cb = json.loads(cb_path.read_text(encoding="utf-8"))
    assert cb["total_scenarios"] >= 50
    pol = PolicyConfig(passive_suspicion_threshold=0.61)
    for sc in cb["scenarios"]:
        from cryptolens_ref.evidence import EvidenceRecord
        sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion"))
        from build_adversarial_casebook import evidence_record_from_dict

        recs = [evidence_record_from_dict(d) for d in sc["records"]]
        pred = run_cryptolens_v2_nexus(recs, pol, abstain_enabled=True)
        assert pred.decision not in sc["catastrophic_decisions"], f"{sc['scenario_id']}: {pred.decision}"
        if sc["has_hard_violation"]:
            assert pred.preserved_crypto_violation and not pred.abstained, sc["scenario_id"]


_CASEBOOK_ARCHETYPES = [
    "broken_c2pa_clean_passive",
    "conflicting_passive_detectors",
    "cycle_plus_hard_violation",
    "dependency_cycle_abstain",
    "derived_double_count",
    "e2e_pixel_intact",
    "e2e_pixel_tamper",
    "expired_signer_no_tsa",
    "hard_violation_plus_ood",
    "insufficient_evidence",
    "passive_ood_abstain",
    "revoked_signer",
    "spatial_cross_image_replay",
    "spatial_root_only_violation",
    "stripped_blur_evasion",
    "stripped_high_passive",
    "untrusted_signer",
    "valid_c2pa_ai_wm_clash",
    "valid_c2pa_benign_passive_fp",
    "valid_c2pa_clean",
    "valid_c2pa_failed_parent",
    "wm_ambiguous_collision",
    "wm_binding_mismatch_cf09",
    "wm_c2pa_locator_mismatch",
    "wm_recovered_spatial_match",
    "wm_transplantation",
]


@pytest.mark.parametrize("archetype", _CASEBOOK_ARCHETYPES)
def test_each_casebook_archetype_enforces_epistemic_guarantees(archetype):
    cb_path = ROOT / "experiments" / "hybrid-fusion" / "adversarial_casebook_m06.json"
    cb = json.loads(cb_path.read_text(encoding="utf-8"))
    pol = PolicyConfig(passive_suspicion_threshold=0.61)
    sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion"))
    from build_adversarial_casebook import evidence_record_from_dict

    sub = [s for s in cb["scenarios"] if s["archetype"] == archetype]
    assert sub, f"Missing scenarios for archetype {archetype}"
    for sc in sub:
        recs = [evidence_record_from_dict(d) for d in sc["records"]]
        pred = run_cryptolens_v2_nexus(recs, pol, abstain_enabled=True)
        assert pred.decision not in sc["catastrophic_decisions"]
        for exp_cf in sc["expected_conflicts"]:
            assert any(dc.startswith(exp_cf) for dc in pred.detected_conflicts), f"{archetype}: missing {exp_cf}"


def test_orchestrator_trufor_research_gate_enforced():
    img = _png_bytes(303, tamper=False, width=128, height=128)
    cfg = OrchestratorConfig(watermark_mode="none", passive_mode="trufor", allow_research_models=False)
    res = analyze_media_four_signal(img, filename="trufor_blocked.png", config=cfg, observed_at=NOW)
    assert res["stage_diagnostics"]["passive"]["status"] == "UNAVAILABLE"
    assert res["fusion_report"]["selective_decision"]["abstention_triggered"] is True


def test_orchestrator_classical_watermark_roundtrip(tmp_path):
    from cryptolens_ref.watermark.classical import ClassicalDctQimBackend
    from cryptolens_ref.watermark.payload import encode_locator_payload

    base = Image.open(io.BytesIO(_png_bytes(404, width=256, height=256))).convert("RGB")
    payload = encode_locator_payload(1, 7, "a1b2c3d4e5f6", ecc_schema_id=1)
    wm_img = ClassicalDctQimBackend().encode(base, payload)
    buf = io.BytesIO()
    wm_img.save(buf, format="PNG")
    cfg = OrchestratorConfig(watermark_mode="classical", passive_mode="none", watermark_registry_dir=tmp_path)
    res = analyze_media_four_signal(buf.getvalue(), filename="wm.png", config=cfg, observed_at=NOW)
    assert res["stage_diagnostics"]["watermark"]["detected"] is True


def test_orchestrator_rejects_oversized_or_online_config():
    img = _png_bytes(505)
    with pytest.raises(ValueError):
        analyze_media_four_signal(img, config=OrchestratorConfig(mode="online_authorized"))
    with pytest.raises(ValueError):
        analyze_media_four_signal(img, config=OrchestratorConfig(max_asset_bytes=16))
    with pytest.raises(ValueError):
        analyze_media_four_signal(b"", config=OrchestratorConfig())


@pytest.mark.parametrize("baseline_name", list(ALL_BASELINES.keys()))
def test_all_eight_baselines_run_on_cf01_clash(baseline_name):
    pol = PolicyConfig(passive_suspicion_threshold=0.61)
    records = [
        _rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, VerificationStatus.VALID),
        _rec("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
        _rec("s1", EvidenceClass.SIGNER_ASSERTION, VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, attrs={"digital_source_type": "digitalCapture"}),
        _rec("w1", EvidenceClass.WATERMARK_OUTPUT, VerificationStatus.VALID, score=0.92, attrs={"watermark_kind": "ai_generated", "watermark_state": "RECOVERED_AND_MATCHED_BY_LOCATOR"}),
        _rec("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, VerificationStatus.VALID, score=0.20),
    ]
    pred = ALL_BASELINES[baseline_name](records, pol)
    assert pred.method_id == baseline_name
    if baseline_name == "cryptolens_v2_nexus_abstain":
        assert pred.decision == "CONFLICTING_EVIDENCE"
        assert pred.preserved_crypto_violation is True
        assert any(c.startswith("CF-01_") for c in pred.detected_conflicts)
    elif baseline_name in ("c2pa_only", "simple_rule_based_fusion", "calibrated_statistical_fusion"):
        # Demonstrates why naive/single-signal baselines fail CF-01
        assert pred.decision == "VERIFIED_PROVENANCE"
