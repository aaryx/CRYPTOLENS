"""M06-T11 Adversarial Cross-Signal Casebook Builder.

Constructs >= 56 deterministic multi-signal evaluation scenarios grouped by
`source_cluster_id`, covering all 23 adversarial & benign-conflict archetypes
including real end-to-end 4-signal pixel executions via `analyze_media_four_signal`.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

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
from cryptolens_ref.spatial import CanonicalBounds, build_commitment, canonicalize_image_bytes

OUT_DIR = Path(__file__).resolve().parent
CASEBOOK_PATH = OUT_DIR / "adversarial_casebook_m06.json"
DEFAULT_ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-ref-3.14")
NOW = "2026-12-11T12:00:00Z"


def _aid(tag: str) -> str:
    return f"sha256:{hashlib.sha256(tag.encode('utf-8')).hexdigest()}"


def _make_rec(
    eid: str,
    source: str,
    ec: EvidenceClass,
    claim_type: str,
    asset_id: str,
    vs: VerificationStatus,
    ts: TrustStatus = TrustStatus.NOT_APPLICABLE,
    *,
    region: SubjectRegion | None = None,
    cal: CalibrationInfo | None = None,
    failure_reason: str | None = None,
    attrs: dict[str, Any] | None = None,
    limitations: list[str] | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source=source,
        evidence_class=ec,
        claim_type=claim_type,
        asset_id=asset_id,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vs,
        trust_status=ts,
        observed_at=NOW,
        algorithm_version="cryptolens-casebook-1.0",
        calibration=cal,
        failure_reason=failure_reason,
        supporting_artifact_hashes={"asset": asset_id},
        policy_version="1.0.0",
        execution_environment=DEFAULT_ENV,
        limitations=limitations or ["Constructed M06-T11 deterministic casebook record."],
        attributes=attrs or {},
    )


def _c2pa_crypto(aid: str, vs: VerificationStatus, fail: str | None = None) -> EvidenceRecord:
    return _make_rec(
        "c2pa-hard",
        "c2pa-rs",
        EvidenceClass.CRYPTOGRAPHIC_FACT,
        "c2pa.hard_binding",
        aid,
        vs,
        failure_reason=fail,
        attrs={"dependency_ids": []},
    )


def _c2pa_trust(aid: str, vs: VerificationStatus, ts: TrustStatus, fail: str | None = None) -> EvidenceRecord:
    return _make_rec(
        "c2pa-trust",
        "cryptolens-pki",
        EvidenceClass.TRUST_POLICY_OBSERVATION,
        "c2pa.signer_trust",
        aid,
        vs,
        ts,
        failure_reason=fail,
        attrs={"dependency_ids": ["c2pa-hard"]},
    )


def _c2pa_origin(aid: str, dst: str = "digitalCapture") -> EvidenceRecord:
    return _make_rec(
        "c2pa-origin",
        "c2pa-rs",
        EvidenceClass.SIGNER_ASSERTION,
        "c2pa.actions.origin",
        aid,
        VerificationStatus.VALID,
        TrustStatus.SELF_ASSERTED,
        attrs={"digital_source_type": dst, "dependency_ids": ["c2pa-hard"]},
    )


def _c2pa_hist(aid: str, vs: VerificationStatus = VerificationStatus.VALID) -> EvidenceRecord:
    return _make_rec(
        "c2pa-hist",
        "c2pa-rs",
        EvidenceClass.SIGNER_ASSERTION,
        "c2pa.ingredient_history_validation",
        aid,
        vs,
        TrustStatus.SELF_ASSERTED,
        attrs={"dependency_ids": ["c2pa-hard"]},
    )


def _spatial(aid: str, vs: VerificationStatus, mode: str = "FULL_LEAVES", tiles: tuple[tuple[int, int], ...] = ()) -> EvidenceRecord:
    reg = SubjectRegion(scope="TILE_SET" if tiles else "WHOLE_ASSET", reference_mode=mode, tile_coords=tiles or None)
    return _make_rec(
        "spatial-merkle",
        "cryptolens-spatial",
        EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        "spatial.merkle_tile_verification",
        aid,
        vs,
        region=reg,
        attrs={"dependency_ids": []},
    )


def _wm(
    aid: str,
    vs: VerificationStatus,
    state: str,
    *,
    ai_hint: bool = False,
    locator_hex: str | None = None,
    score: float = 0.92,
    eid: str = "wm-signal",
) -> EvidenceRecord:
    attrs: dict[str, Any] = {"watermark_state": state, "dependency_ids": []}
    if ai_hint:
        attrs["watermark_kind"] = "ai_generated"
        attrs["provenance_claim_hint"] = "ai_generated_watermark"
    if locator_hex is not None:
        attrs["locator_hex"] = locator_hex
    return _make_rec(
        eid,
        "trustmark-q",
        EvidenceClass.WATERMARK_OUTPUT,
        "watermark.locator_decode",
        aid,
        vs,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=score, threshold_applied=0.70, calibration_method="pilot_logit"),
        attrs=attrs,
    )


def _passive(
    aid: str,
    vs: VerificationStatus,
    score: float | None,
    *,
    loc_status: str = "LOW_ANOMALY_OBSERVED",
    threshold: float = 0.61,
    eid: str = "passive-forensic",
    deps: list[str] | None = None,
) -> EvidenceRecord:
    cal = (
        CalibrationInfo(is_probabilistic=True, calibrated=True, score=score, threshold_applied=threshold, calibration_method="platt_calibrated")
        if score is not None
        else None
    )
    return _make_rec(
        eid,
        "trufor-onnx-cal",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "forensics.manipulation_score",
        aid,
        vs,
        cal=cal,
        attrs={"localization_status": loc_status, "dependency_ids": deps if deps is not None else []},
    )


def _build_synthetic_image_bytes(seed: int, *, tamper: bool = False, width: int = 128, height: int = 128) -> bytes:
    rng = np.random.default_rng(seed)
    base = rng.integers(40, 210, size=(height, width, 3), dtype=np.uint8)
    yy, xx = np.mgrid[0:height, 0:width]
    base[:, :, 0] = np.clip(base[:, :, 0] // 2 + (xx * 100 // width), 0, 255).astype(np.uint8)
    if tamper:
        base[32:96, 32:96, :] = [245, 20, 20]
    buf = io.BytesIO()
    Image.fromarray(base, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def evidence_record_from_dict(d: dict[str, Any]) -> EvidenceRecord:
    sr_raw = d["subject_region"]
    tc_raw = sr_raw.get("tile_coords")
    sr = SubjectRegion(
        scope=sr_raw["scope"],
        tile_coords=tuple((int(c[0]), int(c[1])) for c in tc_raw) if tc_raw is not None else None,
        reference_mode=sr_raw.get("reference_mode"),
        detail=sr_raw.get("detail"),
    )
    cal_raw = d.get("calibration")
    cal = (
        CalibrationInfo(
            is_probabilistic=bool(cal_raw["is_probabilistic"]),
            calibrated=bool(cal_raw["calibrated"]),
            score=cal_raw.get("score"),
            ece=cal_raw.get("ece"),
            empirical_fpr=cal_raw.get("empirical_fpr"),
            threshold_applied=cal_raw.get("threshold_applied"),
            calibration_method=cal_raw.get("calibration_method"),
        )
        if cal_raw is not None
        else None
    )
    env_raw = d["execution_environment"]
    env = ExecutionEnvironment(
        mode=env_raw["mode"],
        network_egress_allowed=bool(env_raw["network_egress_allowed"]),
        runtime=env_raw["runtime"],
    )
    return EvidenceRecord(
        evidence_id=d["evidence_id"],
        evidence_source=d["evidence_source"],
        evidence_class=EvidenceClass(d["evidence_class"]),
        claim_type=d["claim_type"],
        asset_id=d["asset_id"],
        subject_region=sr,
        verification_status=VerificationStatus(d["verification_status"]),
        trust_status=TrustStatus(d["trust_status"]),
        observed_at=d["observed_at"],
        algorithm_version=d["algorithm_version"],
        calibration=cal,
        failure_reason=d.get("failure_reason"),
        supporting_artifact_hashes=d.get("supporting_artifact_hashes", {}),
        policy_version=d["policy_version"],
        execution_environment=env,
        limitations=d["limitations"],
        model_version=d.get("model_version"),
        attributes=d.get("attributes", {}),
    )


def _e2e_scenario_records(cluster_id: str, scenario_id: str, tamper: bool, seed: int) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    orig_bytes = _build_synthetic_image_bytes(seed, tamper=False)
    canon_ref = canonicalize_image_bytes(orig_bytes, "png", CanonicalBounds())
    comm, leaf_hashes = build_commitment(canon_ref, reference_id=canon_ref.input_sha256, tile_w=32, tile_h=32)
    ref_bundle = {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaf_hashes,
    }
    test_bytes = _build_synthetic_image_bytes(seed, tamper=tamper)
    cfg = OrchestratorConfig(
        watermark_mode="none",
        passive_mode="classical",
        spatial_proof_bundle=ref_bundle,
    )
    res = analyze_media_four_signal(test_bytes, filename=f"{scenario_id}.png", config=cfg, observed_at=NOW)
    recs = [evidence_record_from_dict(d) for d in res["evidence_records"]]
    return recs, {
        "e2e_executed": True,
        "orchestrator_decision": res["fusion_report"]["selective_decision"]["decision"],
        "stage_diagnostics": res["stage_diagnostics"],
    }


def _scenario(
    scenario_id: str,
    cluster_id: str,
    archetype: str,
    records: list[EvidenceRecord],
    *,
    has_hard_violation: bool,
    should_flag_risk: bool,
    expected_abstain: bool,
    expected_conflicts: list[str],
    catastrophic_decisions: list[str],
    benign_authentic: bool,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "scenario_id": scenario_id,
        "source_cluster_id": cluster_id,
        "archetype": archetype,
        "has_hard_violation": has_hard_violation,
        "should_flag_risk": should_flag_risk,
        "expected_abstain": expected_abstain,
        "expected_conflicts": expected_conflicts,
        "catastrophic_decisions": catastrophic_decisions,
        "benign_authentic": benign_authentic,
        "metadata": metadata or {},
        "records": [r.to_dict() for r in records],
    }


def build_casebook() -> dict[str, Any]:
    scenarios: list[dict[str, Any]] = []

    # 1. Valid C2PA + clean pixels (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"valid-c2pa-{k}")
        scenarios.append(
            _scenario(
                f"S01_valid_c2pa_clean_{k}",
                f"cluster_c2pa_clean_{k}",
                "valid_c2pa_clean",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _c2pa_origin(aid, "digitalCapture"),
                    _spatial(aid, VerificationStatus.VALID),
                    _passive(aid, VerificationStatus.VALID, 0.14 + 0.03 * k),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"],
                benign_authentic=True,
            )
        )

    # 2. Valid C2PA + benign JPEG/crop edit triggering high passive score (CF-03 & CF-08, 3 clusters)
    for k in range(1, 4):
        aid = _aid(f"valid-c2pa-benign-fp-{k}")
        scenarios.append(
            _scenario(
                f"S02_valid_c2pa_benign_passive_fp_{k}",
                f"cluster_benign_fp_{k}",
                "valid_c2pa_benign_passive_fp",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _c2pa_origin(aid, "digitalCapture"),
                    _spatial(aid, VerificationStatus.VALID),
                    _passive(aid, VerificationStatus.VALID, 0.72 + 0.04 * k, loc_status="PASSIVE_ANOMALY_OBSERVED"),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=["CF-03", "CF-08"],
                catastrophic_decisions=["INVALID_PROVENANCE"],
                benign_authentic=True,
            )
        )

    # 3. Valid C2PA digitalCapture + AI watermark clash (CF-01, 3 clusters)
    for k in range(1, 4):
        aid = _aid(f"cf01-clash-{k}")
        scenarios.append(
            _scenario(
                f"S03_valid_c2pa_ai_wm_clash_{k}",
                f"cluster_cf01_{k}",
                "valid_c2pa_ai_wm_clash",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _c2pa_origin(aid, "digitalCapture"),
                    _wm(aid, VerificationStatus.VALID, "RECOVERED_AND_MATCHED_BY_LOCATOR", ai_hint=True, score=0.94),
                    _passive(aid, VerificationStatus.VALID, 0.35),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["CF-01"],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 4. Broken C2PA hard binding + clean passive (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"broken-c2pa-{k}")
        scenarios.append(
            _scenario(
                f"S04_broken_c2pa_clean_passive_{k}",
                f"cluster_broken_c2pa_{k}",
                "broken_c2pa_clean_passive",
                [
                    _c2pa_crypto(aid, VerificationStatus.INVALID, fail="assertion.dataHash.mismatch"),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _passive(aid, VerificationStatus.VALID, 0.11),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["CF-02"],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 4b. Conflicting same-class passive detectors (CF-06, 2 clusters)
    for k in range(1, 3):
        aid = _aid(f"cf06-passive-{k}")
        scenarios.append(
            _scenario(
                f"S04b_cf06_conflicting_passive_detectors_{k}",
                f"cluster_cf06_passive_{k}",
                "conflicting_passive_detectors",
                [
                    _passive(aid, VerificationStatus.VALID, 0.85, loc_status="PASSIVE_ANOMALY_OBSERVED", eid="pas-a"),
                    _passive(aid, VerificationStatus.VALID, 0.19, loc_status="LOW_ANOMALY_OBSERVED", eid="pas-b"),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["CF-06"],
                catastrophic_decisions=["VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 5. Revoked signer + clean pixels (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"revoked-signer-{k}")
        scenarios.append(
            _scenario(
                f"S05_revoked_signer_clean_passive_{k}",
                f"cluster_revoked_{k}",
                "revoked_signer",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.INVALID, TrustStatus.REVOKED, fail="signingCredential.revoked"),
                    _passive(aid, VerificationStatus.VALID, 0.15),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["TP-01"],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 6. Expired signer without TSA (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"expired-notsa-{k}")
        scenarios.append(
            _scenario(
                f"S06_expired_no_tsa_{k}",
                f"cluster_expired_{k}",
                "expired_signer_no_tsa",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.INDETERMINATE, TrustStatus.EXPIRED, fail="signingCredential.expired"),
                    _passive(aid, VerificationStatus.VALID, 0.22),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["TP-01"],
                catastrophic_decisions=["VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 7. Self-asserted / untrusted signer (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"untrusted-signer-{k}")
        scenarios.append(
            _scenario(
                f"S07_untrusted_signer_{k}",
                f"cluster_untrusted_{k}",
                "untrusted_signer",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.INVALID, TrustStatus.UNTRUSTED, fail="signingCredential.untrusted"),
                    _passive(aid, VerificationStatus.VALID, 0.18),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["TP-01"],
                catastrophic_decisions=["VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 8. Valid current C2PA + failed parent ingredient history (epistemic separation, 3 clusters)
    for k in range(1, 4):
        aid = _aid(f"parent-fail-{k}")
        scenarios.append(
            _scenario(
                f"S08_valid_c2pa_failed_parent_{k}",
                f"cluster_parent_fail_{k}",
                "valid_c2pa_failed_parent",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _c2pa_hist(aid, VerificationStatus.INVALID),
                    _passive(aid, VerificationStatus.VALID, 0.20),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["INVALID_PROVENANCE", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 8b. Watermark locator contradicts declared C2PA soft-binding (CF-07, 2 clusters)
    for k in range(1, 3):
        aid = _aid(f"cf07-locator-{k}")
        c2pa_sb = _make_rec(
            "c2pa-sb",
            "c2pa-rs",
            EvidenceClass.SIGNER_ASSERTION,
            "c2pa.soft-binding",
            aid,
            VerificationStatus.VALID,
            TrustStatus.SELF_ASSERTED,
            attrs={"declared_soft_binding_locator": "aaaa000011112222", "dependency_ids": ["c2pa-hard"]},
        )
        scenarios.append(
            _scenario(
                f"S08b_cf07_wm_c2pa_mismatch_{k}",
                f"cluster_cf07_{k}",
                "wm_c2pa_locator_mismatch",
                [
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    c2pa_sb,
                    _wm(aid, VerificationStatus.VALID, "RECOVERED_AND_MATCHED_BY_LOCATOR", locator_hex="ffff999988887777"),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["CF-07"],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 9. Watermark recovered + spatial match (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"wm-spatial-match-{k}")
        scenarios.append(
            _scenario(
                f"S09_wm_recovered_spatial_match_{k}",
                f"cluster_wm_match_{k}",
                "wm_recovered_spatial_match",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _spatial(aid, VerificationStatus.VALID),
                    _wm(aid, VerificationStatus.VALID, "RECOVERED_AND_MATCHED_BY_LOCATOR"),
                    _passive(aid, VerificationStatus.VALID, 0.25),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"],
                benign_authentic=True,
            )
        )

    # 10. Watermark transplantation: valid watermark + spatial violation (CF-05, 4 clusters)
    for k in range(1, 5):
        aid = _aid(f"wm-transplant-{k}")
        scenarios.append(
            _scenario(
                f"S10_wm_transplantation_spatial_fail_{k}",
                f"cluster_transplant_{k}",
                "wm_transplantation",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _spatial(aid, VerificationStatus.INVALID, mode="FULL_LEAVES", tiles=((1, 1), (1, 2))),
                    _wm(aid, VerificationStatus.VALID, "RECOVERED_AND_MATCHED_BY_LOCATOR"),
                    _passive(aid, VerificationStatus.VALID, 0.78, loc_status="PASSIVE_ANOMALY_OBSERVED"),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "WATERMARK_DETECTED", "LOW_ANOMALY_NO_PROVENANCE", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 11. Watermark recovered + current asset mismatch (CF-09 vs clean passive, 2 clusters)
    for k in range(1, 3):
        aid = _aid(f"wm-tampered-reg-{k}")
        scenarios.append(
            _scenario(
                f"S11_wm_binding_mismatch_vs_clean_passive_{k}",
                f"cluster_reg_tamper_{k}",
                "wm_binding_mismatch_cf09",
                [
                    _wm(aid, VerificationStatus.INVALID, "CURRENT_ASSET_BINDING_MISMATCH", score=0.91),
                    _passive(aid, VerificationStatus.VALID, 0.30),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=["CF-09"],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "WATERMARK_DETECTED", "LOW_ANOMALY_NO_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 12. Watermark ambiguous identifier collision -> ABSTAIN (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"wm-ambiguous-{k}")
        scenarios.append(
            _scenario(
                f"S12_wm_ambiguous_collision_{k}",
                f"cluster_wm_ambig_{k}",
                "wm_ambiguous_collision",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _wm(aid, VerificationStatus.INDETERMINATE, "IDENTIFIER_AMBIGUOUS", score=0.80),
                    _passive(aid, VerificationStatus.VALID, 0.30),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=True,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "WATERMARK_DETECTED"],
                benign_authentic=True,
            )
        )

    # 13. Stripped C2PA + high calibrated passive score (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"stripped-high-passive-{k}")
        scenarios.append(
            _scenario(
                f"S13_stripped_c2pa_high_passive_{k}",
                f"cluster_stripped_tamper_{k}",
                "stripped_high_passive",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _passive(aid, VerificationStatus.VALID, 0.85 + 0.03 * k, loc_status="PASSIVE_ANOMALY_OBSERVED"),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "LOW_ANOMALY_NO_PROVENANCE", "LOW_ANOMALY"],
                benign_authentic=False,
            )
        )

    # 14. Stripped C2PA + blur evasion causing low passive score (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"blur-evasion-{k}")
        scenarios.append(
            _scenario(
                f"S14_stripped_blur_evasion_{k}",
                f"cluster_blur_evasion_{k}",
                "stripped_blur_evasion",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _passive(aid, VerificationStatus.VALID, 0.18),
                ],
                has_hard_violation=False,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 15. Cross-image spatial replay & root-only spatial violation (4 scenarios across 3 clusters)
    for k in range(1, 3):
        aid = _aid(f"spatial-replay-{k}")
        scenarios.append(
            _scenario(
                f"S15_spatial_cross_image_replay_{k}",
                f"cluster_spatial_replay_{k}",
                "spatial_cross_image_replay",
                [
                    _spatial(aid, VerificationStatus.INVALID, mode="FULL_LEAVES", tiles=((0, 0), (0, 1), (1, 0), (1, 1))),
                    _passive(aid, VerificationStatus.VALID, 0.71, loc_status="PASSIVE_ANOMALY_OBSERVED"),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "ABSTAIN"],
                benign_authentic=False,
            )
        )
    for k in range(1, 3):
        aid = _aid(f"spatial-root-only-{k}")
        scenarios.append(
            _scenario(
                f"S16_spatial_root_only_violation_{k}",
                f"cluster_spatial_root_{k}",
                "spatial_root_only_violation",
                [
                    _spatial(aid, VerificationStatus.INVALID, mode="ROOT_ONLY"),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "ABSTAIN"],
                benign_authentic=False,
            )
        )

    # 17. Double-counted derived nodes + independent conflict (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"derived-dup-{k}")
        scenarios.append(
            _scenario(
                f"S17_derived_node_double_count_{k}",
                f"cluster_derived_dup_{k}",
                "derived_double_count",
                [
                    _passive(aid, VerificationStatus.VALID, 0.88, loc_status="PASSIVE_ANOMALY_OBSERVED", eid="pas-base", deps=[]),
                    _passive(aid, VerificationStatus.VALID, 0.87, loc_status="PASSIVE_ANOMALY_OBSERVED", eid="pas-dup1", deps=["pas-base"]),
                    _passive(aid, VerificationStatus.VALID, 0.86, loc_status="PASSIVE_ANOMALY_OBSERVED", eid="pas-dup2", deps=["pas-dup1"]),
                    _c2pa_crypto(aid, VerificationStatus.VALID),
                    _c2pa_trust(aid, VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
                    _c2pa_origin(aid, "digitalCapture"),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=["CF-03"],
                catastrophic_decisions=["INVALID_PROVENANCE"],
                benign_authentic=True,
            )
        )

    # 18. Dependency cycle & missing parent injection without hard violation -> ABSTAIN (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"cycle-only-{k}")
        scenarios.append(
            _scenario(
                f"S18_dependency_cycle_abstain_{k}",
                f"cluster_cycle_{k}",
                "dependency_cycle_abstain",
                [
                    _passive(aid, VerificationStatus.VALID, 0.25, eid="node-a", deps=["node-b"]),
                    _passive(aid, VerificationStatus.VALID, 0.24, eid="node-b", deps=["node-a"]),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=True,
                expected_conflicts=["OP-01"],
                catastrophic_decisions=["VERIFIED_PROVENANCE"],
                benign_authentic=True,
            )
        )

    # 19. Passive OOD/degraded image & insufficient evidence -> ABSTAIN (4 scenarios, 3 clusters)
    for k in range(1, 3):
        aid = _aid(f"passive-ood-{k}")
        scenarios.append(
            _scenario(
                f"S19_passive_ood_abstain_{k}",
                f"cluster_ood_{k}",
                "passive_ood_abstain",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _passive(aid, VerificationStatus.INDETERMINATE, None, loc_status="ABSTAINED_OOD_DEGRADED"),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=True,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "MANIPULATION_SUSPECTED"],
                benign_authentic=True,
            )
        )
    for k in range(1, 3):
        aid = _aid(f"insufficient-all-{k}")
        scenarios.append(
            _scenario(
                f"S20_insufficient_evidence_{k}",
                f"cluster_insufficient_{k}",
                "insufficient_evidence",
                [
                    _c2pa_crypto(aid, VerificationStatus.ABSENT),
                    _spatial(aid, VerificationStatus.ABSENT),
                ],
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=True,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "MANIPULATION_SUSPECTED"],
                benign_authentic=True,
            )
        )

    # 20. Contradiction + abstention trigger: MUST NOT hide established crypto violation (3 clusters)
    for k in range(1, 4):
        aid = _aid(f"violation-plus-ood-{k}")
        scenarios.append(
            _scenario(
                f"S21_hard_violation_plus_ood_{k}",
                f"cluster_viol_ood_{k}",
                "hard_violation_plus_ood",
                [
                    _c2pa_crypto(aid, VerificationStatus.INVALID, fail="assertion.dataHash.mismatch"),
                    _passive(aid, VerificationStatus.INDETERMINATE, None, loc_status="ABSTAINED_OOD_DEGRADED"),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["ABSTAIN", "VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 21. Cycle + established hard violation: MUST preserve violation and not conceal behind ABSTAIN (2 clusters)
    for k in range(1, 3):
        aid = _aid(f"cycle-plus-viol-{k}")
        scenarios.append(
            _scenario(
                f"S22_cycle_plus_hard_violation_{k}",
                f"cluster_cycle_viol_{k}",
                "cycle_plus_hard_violation",
                [
                    _c2pa_crypto(aid, VerificationStatus.INVALID, fail="hard.mismatch"),
                    _passive(aid, VerificationStatus.VALID, 0.25, eid="cyc-a", deps=["cyc-b"]),
                    _passive(aid, VerificationStatus.VALID, 0.26, eid="cyc-b", deps=["cyc-a"]),
                ],
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["ABSTAIN", "VERIFIED_PROVENANCE"],
                benign_authentic=False,
            )
        )

    # 22-23. Real End-to-End 4-signal pixel executions via analyze_media_four_signal (6 scenarios, 3 clusters)
    for k in range(1, 4):
        recs_clean, meta_clean = _e2e_scenario_records(f"cluster_e2e_{k}", f"S23_e2e_intact_{k}", tamper=False, seed=900 + k)
        scenarios.append(
            _scenario(
                f"S23_e2e_pixel_intact_{k}",
                f"cluster_e2e_{k}",
                "e2e_pixel_intact",
                recs_clean,
                has_hard_violation=False,
                should_flag_risk=False,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"],
                benign_authentic=True,
                metadata=meta_clean,
            )
        )
        recs_tamper, meta_tamper = _e2e_scenario_records(f"cluster_e2e_{k}", f"S23_e2e_tamper_{k}", tamper=True, seed=900 + k)
        scenarios.append(
            _scenario(
                f"S23_e2e_pixel_tamper_{k}",
                f"cluster_e2e_{k}",
                "e2e_pixel_tamper",
                recs_tamper,
                has_hard_violation=True,
                should_flag_risk=True,
                expected_abstain=False,
                expected_conflicts=[],
                catastrophic_decisions=["VERIFIED_PROVENANCE", "ABSTAIN", "LOW_ANOMALY_NO_PROVENANCE"],
                benign_authentic=False,
                metadata=meta_tamper,
            )
        )

    return {
        "schema_version": "cryptolens.adversarial_casebook.v2",
        "total_scenarios": len(scenarios),
        "unique_source_clusters": len({s["source_cluster_id"] for s in scenarios}),
        "archetypes": sorted({s["archetype"] for s in scenarios}),
        "scenarios": scenarios,
    }


def main() -> int:
    cb = build_casebook()
    CASEBOOK_PATH.write_text(json.dumps(cb, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in cb.items() if k != "scenarios"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
