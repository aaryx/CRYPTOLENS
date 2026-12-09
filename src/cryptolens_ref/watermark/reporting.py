"""Normalizes watermark inference & offline registry recovery into CRYPTOLENS typed EvidenceRecords (`M04-T14`)."""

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
from .classical import WatermarkDecodeResult
from .registry import RecoveredProvenanceResult, RegistryLookupResult


def normalize_watermark_observations(
    *,
    asset_id: str,
    decode_result: WatermarkDecodeResult,
    lookup_result: RegistryLookupResult | None,
    recovered_result: RecoveredProvenanceResult | None,
    policy_version: str,
    env: ExecutionEnvironment,
    empirical_fpr: float | None = None,
    watermark_kind: str = "provenance_locator",
    observed_at: str | None = None,
) -> list[EvidenceRecord]:
    """Converts detector + registry + recovered manifest checks into strictly separated EvidenceRecords."""
    ts = observed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hashes = {"input": asset_id}
    records: list[EvidenceRecord] = []

    is_unavailable = decode_result.status_detail.startswith(("ANALYSIS_FAILED", "UNSUPPORTED_", "UNEXPECTED_OUTPUT_SHAPE"))
    if is_unavailable:
        records.append(
            EvidenceRecord(
                evidence_id=f"wm-op-{asset_id[-8:]}",
                evidence_source=decode_result.algorithm,
                evidence_class=EvidenceClass.WATERMARK_OUTPUT,
                claim_type="watermark.detection",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=(
                    VerificationStatus.UNSUPPORTED
                    if decode_result.status_detail.startswith("UNSUPPORTED_")
                    else VerificationStatus.FAILED
                ),
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at=ts,
                algorithm_version=decode_result.model_version,
                calibration=None,
                failure_reason=decode_result.status_detail,
                supporting_artifact_hashes=hashes,
                policy_version=policy_version,
                execution_environment=env,
                limitations=[
                    "Watermark backend failed or encountered an unsupported asset/state (WATERMARK_ANALYSIS_UNAVAILABLE); absence is never inferred."
                ],
                model_version=decode_result.model_version,
                attributes={"watermark_state": "WATERMARK_ANALYSIS_UNAVAILABLE"},
            )
        )
        return records

    cal = CalibrationInfo(
        is_probabilistic=False,
        calibrated=(empirical_fpr is not None),
        score=None,
        empirical_fpr=empirical_fpr,
        calibration_method="empirical_negative_control_margin" if empirical_fpr is not None else None,
    )

    if not decode_result.detected or decode_result.payload is None:
        records.append(
            EvidenceRecord(
                evidence_id=f"wm-det-{asset_id[-8:]}",
                evidence_source=decode_result.algorithm,
                evidence_class=EvidenceClass.WATERMARK_OUTPUT,
                claim_type="watermark.detection",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=VerificationStatus.ABSENT,
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at=ts,
                algorithm_version=decode_result.model_version,
                calibration=cal,
                failure_reason=decode_result.status_detail,
                supporting_artifact_hashes=hashes,
                policy_version=policy_version,
                execution_environment=env,
                limitations=[
                    "WATERMARK_NOT_DETECTED does not establish stripping, tampering, or synthetic origin (INV-WM-02)."
                ],
                model_version=decode_result.model_version,
                attributes={
                    "watermark_state": "WATERMARK_NOT_DETECTED",
                    "confidence_margin": round(decode_result.confidence_margin, 4),
                },
            )
        )
        return records

    payload = decode_result.payload
    wm_attrs: dict[str, Any] = {
        "watermark_state": "WATERMARK_DETECTED",
        "watermark_kind": watermark_kind,
        "protocol_version": payload.protocol_version,
        "namespace_id": payload.namespace_id,
        "locator_hex": payload.locator_hex,
        "ecc_schema_id": payload.trustmark_ecc_schema_id,
        "c2pa_soft_binding_value": payload.c2pa_soft_binding_value,
        "bitflips_corrected": decode_result.bitflips_corrected,
        "confidence_margin": round(decode_result.confidence_margin, 4),
    }

    rec_trust = TrustStatus.SELF_ASSERTED
    rec_status = VerificationStatus.VALID
    extra_lims = [
        "Decoded watermark locator establishes signal presence and ECC parity only, never cryptographic creator identity or scene truth (INV-WM-01, INV-WM-03)."
    ]
    if lookup_result is not None:
        wm_attrs["registry_resolution_status"] = lookup_result.resolution_status
        extra_lims.extend(lookup_result.warnings)
        if lookup_result.resolution_status == "IDENTIFIER_UNRESOLVED":
            wm_attrs["watermark_state"] = "IDENTIFIER_UNRESOLVED"
        elif lookup_result.resolution_status == "IDENTIFIER_AMBIGUOUS":
            wm_attrs["watermark_state"] = "IDENTIFIER_AMBIGUOUS"
            wm_attrs["candidate_record_ids"] = [r["record_id"] for r in lookup_result.records]
        elif lookup_result.resolution_status == "CORRUPTED_RECORD":
            wm_attrs["watermark_state"] = "WATERMARK_ANALYSIS_UNAVAILABLE"
            rec_status = VerificationStatus.FAILED
            rec_trust = TrustStatus.UNTRUSTED
        elif lookup_result.resolution_status == "RESOLVED_SINGLE" and recovered_result is not None:
            hashes["recovered_reference_asset"] = lookup_result.records[0]["reference_asset_sha256"]
            hashes["recovered_manifest"] = lookup_result.records[0]["manifest_sha256"]
            wm_attrs["recovered_reference_status"] = recovered_result.recovery_status
            wm_attrs["candidate_matches_reference_bytes"] = recovered_result.candidate_matches_reference_bytes
            extra_lims.extend(recovered_result.warnings)
            if recovered_result.recovery_status == "RECOVERED_PROVENANCE_VALIDATED":
                rec_trust = TrustStatus.TRUSTED_OFFLINE_UNCHECKED
                wm_attrs["watermark_state"] = (
                    "RECOVERED_PROVENANCE_VALIDATED"
                    if recovered_result.candidate_matches_reference_bytes
                    else "CURRENT_ASSET_BINDING_MISMATCH"
                )
            elif recovered_result.recovery_status == "REFERENCE_RECORD_UNTRUSTED":
                rec_trust = TrustStatus.UNTRUSTED
                wm_attrs["watermark_state"] = "REFERENCE_RECORD_UNTRUSTED"
            else:
                rec_trust = TrustStatus.UNTRUSTED
                rec_status = VerificationStatus.INVALID
                wm_attrs["watermark_state"] = "WATERMARK_PROVENANCE_CONFLICT"

    records.append(
        EvidenceRecord(
            evidence_id=f"wm-det-{payload.locator_hex}",
            evidence_source=decode_result.algorithm,
            evidence_class=EvidenceClass.WATERMARK_OUTPUT,
            claim_type="watermark.soft_binding",
            asset_id=asset_id,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=rec_status,
            trust_status=rec_trust,
            observed_at=ts,
            algorithm_version=decode_result.model_version,
            calibration=cal,
            failure_reason=None if rec_status == VerificationStatus.VALID else decode_result.status_detail,
            supporting_artifact_hashes=hashes,
            policy_version=policy_version,
            execution_environment=env,
            limitations=extra_lims,
            model_version=decode_result.model_version,
            attributes=wm_attrs,
        )
    )
    return records
