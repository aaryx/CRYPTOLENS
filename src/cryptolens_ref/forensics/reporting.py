"""Schema-conformant passive localization reporting and EvidenceRecord emission (M05-T09)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from .localization import PassiveLocalizationResult

NON_CRYPTOGRAPHIC_NOTICE = (
    "Passive forensic outputs represent heuristic or learned statistical anomaly signals. "
    "They are not cryptographic proof of tampering or creator identity, and absence of anomaly does not prove authenticity."
)


def build_localization_report(
    result: PassiveLocalizationResult,
    *,
    mode: str = "offline_strict",
    provider: str = "CPUExecutionProvider",
    offline_verified: bool = True,
) -> dict[str, Any]:
    """Serialize PassiveLocalizationResult cleanly into cryptolens.forensic_localization.v1 JSON."""
    return {
        "schema_version": "cryptolens.forensic_localization.v1",
        "asset_sha256": result.asset_sha256,
        "model_id": result.model_id,
        "model_version": result.model_version,
        "distribution_tier": result.distribution_tier,
        "evidence_class": EvidenceClass.PASSIVE_FORENSIC_PREDICTION.value,
        "canonicalization_profile": "FORENSIC_CANON_V1",
        "exif_orientation": result.exif_orientation,
        "oriented_shape": [result.oriented_shape[0], result.oriented_shape[1]],
        "native_output_shape": [result.native_output_shape[0], result.native_output_shape[1]],
        "upsampled_for_alignment": result.upsampled_for_alignment,
        "status": result.status,
        "failure_reason": result.failure_reason,
        "image_level": {
            "raw_score": result.raw_score,
            "calibrated_score": result.calibrated_score,
            "threshold_applied": result.threshold_applied,
            "calibrated": result.calibrated,
            "calibration_method": result.calibration_method,
            "uncertainty_state": result.uncertainty_state,
            "decision_label": result.decision_label,
        },
        "spatial_summary": dict(result.spatial_summary),
        "regions": [
            {
                "region_id": r.region_id,
                "state": r.state,
                "bbox_xyxy": list(r.bbox_xyxy),
                "pixel_area": r.pixel_area,
                "area_fraction": r.area_fraction,
                "mean_anomaly": r.mean_anomaly,
                "mean_reliability": r.mean_reliability,
                "peak_anomaly": r.peak_anomaly,
            }
            for r in result.regions
        ],
        "artifact_hashes": dict(result.artifact_hashes),
        "execution_environment": {
            "mode": mode,
            "network_egress_allowed": False,
            "provider": provider,
            "offline_verified": offline_verified,
        },
        "limitations": list(result.limitations) if result.limitations else [NON_CRYPTOGRAPHIC_NOTICE],
        "non_cryptographic_notice": NON_CRYPTOGRAPHIC_NOTICE,
    }


def localization_to_evidence_record(
    result: PassiveLocalizationResult,
    *,
    policy_version: str = "1.0.0",
    evidence_id: str = "ev-passive-forensic-1",
    observed_at: str | None = None,
    runtime: str = "python-onnx-cpu",
    mode: str = "offline_strict",
) -> EvidenceRecord:
    """Convert PassiveLocalizationResult into an epistemic-safe CRYPTOLENS EvidenceRecord."""
    ts = observed_at or datetime.now(timezone.utc).isoformat()
    if result.status == "ANALYSIS_FAILED":
        vstat = VerificationStatus.FAILED
        cal = None
    elif result.status == "UNSUPPORTED_ASSET":
        vstat = VerificationStatus.UNSUPPORTED
        cal = None
    elif result.status == "INDETERMINATE_ABSTAINED":
        vstat = VerificationStatus.INDETERMINATE
        cal = CalibrationInfo(
            is_probabilistic=True,
            calibrated=result.calibrated,
            score=result.calibrated_score,
            ece=result.ece,
            empirical_fpr=result.empirical_fpr,
            threshold_applied=result.threshold_applied,
            calibration_method=result.calibration_method,
        )
    else:
        vstat = VerificationStatus.VALID
        cal = CalibrationInfo(
            is_probabilistic=True,
            calibrated=result.calibrated,
            score=result.calibrated_score,
            ece=result.ece,
            empirical_fpr=result.empirical_fpr,
            threshold_applied=result.threshold_applied,
            calibration_method=result.calibration_method,
        )

    scope = "PIXEL_MASK" if result.regions else "WHOLE_ASSET"
    return EvidenceRecord(
        evidence_id=evidence_id,
        evidence_source=f"passive_forensics:{result.model_id}",
        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        claim_type="passive_tamper_localization",
        asset_id=f"sha256:{result.asset_sha256}",
        subject_region=SubjectRegion(
            scope=scope,
            detail=f"oriented_shape={result.oriented_shape[0]}x{result.oriented_shape[1]}; regions={len(result.regions)}",
        ),
        verification_status=vstat,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at=ts,
        algorithm_version="spectra-v1",
        model_version=result.model_version,
        calibration=cal,
        failure_reason=result.failure_reason,
        supporting_artifact_hashes=dict(result.artifact_hashes),
        policy_version=policy_version,
        execution_environment=ExecutionEnvironment(
            mode=mode,
            network_egress_allowed=False,
            runtime=runtime,
        ),
        limitations=list(result.limitations),
        attributes={
            "distribution_tier": result.distribution_tier,
            "localization_status": result.status,
            "uncertainty_state": result.uncertainty_state,
            "has_learned_reliability": result.has_learned_reliability,
            "valid_coverage_fraction": result.spatial_summary.get("valid_coverage_fraction"),
            "anomaly_fraction": result.spatial_summary.get("anomaly_fraction"),
            "region_count": len(result.regions),
        },
    )
