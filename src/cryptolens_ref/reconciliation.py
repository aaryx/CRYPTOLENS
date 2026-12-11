"""Deterministic reconciliation engine implementing typed paraconsistent rules."""

from __future__ import annotations

import hashlib
from typing import Any

from .claims import evaluate_provenance_axes
from .diagnostics import build_limitations, make_conflict
from .evidence import EvidenceClass, EvidenceRecord, TrustStatus, VerificationStatus
from .policy import PolicyConfig
from .trust import evaluate_signer_trust


def _eval_spatial(records: list[EvidenceRecord]) -> str:
    spatial = [r for r in records if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF]
    if not spatial:
        return "NOT_AVAILABLE"
    invalid = [r for r in spatial if r.verification_status == VerificationStatus.INVALID]
    if invalid:
        if any(r.subject_region.reference_mode == "ROOT_ONLY" for r in invalid):
            return "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
        return "SPATIAL_VIOLATION_LOCALIZED"
    if any(r.verification_status in (VerificationStatus.FAILED, VerificationStatus.UNAVAILABLE) for r in spatial):
        return "PROOF_MISSING_OR_MALFORMED"
    valid = [r for r in spatial if r.verification_status == VerificationStatus.VALID]
    if valid:
        if all(r.subject_region.reference_mode == "ROOT_ONLY" for r in valid):
            return "ROOT_ONLY_INTACT"
        return "ALL_TILES_INTACT"
    return "PROOF_MISSING_OR_MALFORMED"


def _eval_watermark(records: list[EvidenceRecord], policy: PolicyConfig) -> str:
    wms = [r for r in records if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT]
    if not wms:
        return "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
    if all(
        r.verification_status in (VerificationStatus.UNSUPPORTED, VerificationStatus.UNAVAILABLE, VerificationStatus.FAILED)
        for r in wms
    ):
        return "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
    for r in wms:
        if r.verification_status == VerificationStatus.VALID:
            fpr_ok = True
            if r.calibration and r.calibration.empirical_fpr is not None:
                fpr_ok = r.calibration.empirical_fpr <= policy.watermark_max_fpr
            if fpr_ok:
                kind = r.attributes.get("watermark_kind")
                if kind == "ai_generated":
                    return "AI_WATERMARK_DETECTED"
                return "PROVENANCE_WATERMARK_DETECTED"
    return "NO_WATERMARK_DETECTED"


def _eval_passive(records: list[EvidenceRecord], policy: PolicyConfig) -> str:
    passive = [r for r in records if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION]
    if not passive:
        return "NOT_RUN"
    if any(r.verification_status == VerificationStatus.INDETERMINATE for r in passive):
        return "DEGRADED_OR_OOD_ABSTAINED"
    if all(r.verification_status in (VerificationStatus.UNSUPPORTED, VerificationStatus.UNAVAILABLE, VerificationStatus.FAILED) for r in passive):
        return "NOT_RUN"
    elevated = False
    for r in passive:
        loc_elevated = r.attributes.get("localization_status") == "PASSIVE_ANOMALY_OBSERVED"
        if r.verification_status == VerificationStatus.VALID and (
            loc_elevated
            or (
                r.calibration
                and r.calibration.score is not None
                and r.calibration.score >= (
                    r.calibration.threshold_applied
                    if r.calibration.threshold_applied is not None
                    else policy.passive_suspicion_threshold
                )
            )
        ):
            elevated = True
        elif r.verification_status == VerificationStatus.INVALID:
            elevated = True
    return "ELEVATED_ANOMALY_CALIBRATED" if elevated else "LOW_ANOMALY"


def reconcile(records: list[EvidenceRecord], policy: PolicyConfig) -> dict[str, Any]:
    """Reconcile heterogeneous typed evidence records deterministically without scalar score averaging."""
    if not records:
        raise ValueError("At least one EvidenceRecord is required")

    # Sort deterministically by evidence_id for strict permutation invariance (INV-08)
    ordered = sorted(records, key=lambda r: r.evidence_id)
    seen_ids: set[str] = set()
    asset_ids: set[str] = set()
    for r in ordered:
        if r.evidence_id in seen_ids:
            raise ValueError(f"Duplicate evidence_id: {r.evidence_id!r}")
        seen_ids.add(r.evidence_id)
        asset_ids.add(r.asset_id)
        if r.policy_version != policy.policy_version:
            raise ValueError(f"Policy version mismatch on {r.evidence_id}: {r.policy_version!r} != {policy.policy_version!r}")
        if policy.mode == "offline_strict" and r.execution_environment.network_egress_allowed:
            raise ValueError(f"Offline strict policy rejects record {r.evidence_id!r} executed with network egress enabled")
    if len(asset_ids) != 1:
        raise ValueError(f"Mismatched asset_id across evidence records: {sorted(asset_ids)}")

    asset_id = ordered[0].asset_id
    ops = [r for r in ordered if r.evidence_class == EvidenceClass.OPERATIONAL_STATE]
    trace: list[str] = [f"Evaluated {len(ordered)} typed evidence records under policy {policy.policy_version} ({policy.mode})."]

    provenance_status, content_integrity, claims_human = evaluate_provenance_axes(ordered)
    signer_trust = evaluate_signer_trust(ordered, provenance_status, policy)
    spatial_proof = _eval_spatial(ordered)
    watermark_evidence = _eval_watermark(ordered, policy)
    forensic_suspicion = _eval_passive(ordered, policy)

    # Detect pairwise conflicts (CF-01 .. CF-06)
    conflicts: list[dict[str, Any]] = []
    crypto_valid_ids = [r.evidence_id for r in ordered if r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT and r.verification_status == VerificationStatus.VALID]
    crypto_invalid_ids = [r.evidence_id for r in ordered if r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT and r.verification_status == VerificationStatus.INVALID]
    human_assertion_ids = [
        r.evidence_id for r in ordered
        if r.evidence_class == EvidenceClass.SIGNER_ASSERTION
        and r.verification_status == VerificationStatus.VALID
        and r.attributes.get("digital_source_type") in ("digitalCapture", "human_capture")
    ]
    ai_wm_ids = [
        r.evidence_id for r in ordered
        if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and r.verification_status == VerificationStatus.VALID
        and r.attributes.get("watermark_kind") == "ai_generated"
    ]
    clean_passive_ids = [
        r.evidence_id for r in ordered
        if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION
        and r.verification_status == VerificationStatus.VALID
        and r.attributes.get("localization_status") != "PASSIVE_ANOMALY_OBSERVED"
        and r.calibration and r.calibration.score is not None
        and r.calibration.score < (r.calibration.threshold_applied if r.calibration.threshold_applied is not None else policy.passive_suspicion_threshold)
    ]
    elevated_passive_ids = [
        r.evidence_id for r in ordered
        if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION
        and (
            r.verification_status == VerificationStatus.INVALID
            or (
                r.verification_status == VerificationStatus.VALID
                and (
                    r.attributes.get("localization_status") == "PASSIVE_ANOMALY_OBSERVED"
                    or (r.calibration and r.calibration.score is not None and r.calibration.score >= (r.calibration.threshold_applied if r.calibration.threshold_applied is not None else policy.passive_suspicion_threshold))
                )
            )
        )
    ]

    if provenance_status == "VERIFIED_BINDING" and claims_human and watermark_evidence == "AI_WATERMARK_DETECTED":
        conflicts.append(make_conflict(
            "cf-01", "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK",
            human_assertion_ids + ai_wm_ids, "CRITICAL",
            "Cryptographic C2PA manifest claims human capture while pixel watermark asserts AI generation.",
        ))

    if content_integrity == "HARD_BINDING_BROKEN" and (clean_passive_ids or watermark_evidence == "PROVENANCE_WATERMARK_DETECTED"):
        wm_ids = [r.evidence_id for r in ordered if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT and r.verification_status == VerificationStatus.VALID]
        conflicts.append(make_conflict(
            "cf-02", "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM",
            crypto_invalid_ids + clean_passive_ids + wm_ids, "CRITICAL",
            "Cryptographic hard binding failed; clean passive or watermark hints cannot override integrity failure.",
        ))

    if provenance_status == "VERIFIED_BINDING" and signer_trust in ("TRUSTED_REVOCATION_CHECKED", "TRUSTED_OFFLINE_UNCHECKED") and forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED":
        conflicts.append(make_conflict(
            "cf-03", "CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY",
            crypto_valid_ids + elevated_passive_ids, "HIGH",
            "Cryptographic binding is intact under a recognized trust anchor, yet passive forensics flagged an anomaly (possible pre-signing edit or false positive).",
        ))

    if spatial_proof in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE") and clean_passive_ids:
        sp_ids = [r.evidence_id for r in ordered if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF and r.verification_status == VerificationStatus.INVALID]
        conflicts.append(make_conflict(
            "cf-04", "CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE",
            sp_ids + clean_passive_ids, "CRITICAL",
            "Authenticated spatial integrity check detected modification despite low passive anomaly score.",
        ))

    # Same-class conflict (CF-06)
    passive_statuses = {
        "elevated" if r.evidence_id in elevated_passive_ids else "clean"
        for r in ordered if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION
        and r.verification_status in (VerificationStatus.VALID, VerificationStatus.INVALID)
    }
    if len(passive_statuses) > 1:
        conflicts.append(make_conflict(
            "cf-06", "CF-06_CONFLICTING_PASSIVE_DETECTORS",
            clean_passive_ids + elevated_passive_ids, "MODERATE",
            "Multiple passive forensic detectors disagree on manipulation suspicion.",
        ))

    spatial_whole = [
        r for r in ordered
        if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF
        and r.subject_region.scope == "WHOLE_ASSET"
        and r.verification_status in (VerificationStatus.VALID, VerificationStatus.INVALID)
    ]
    spatial_whole_statuses = {r.verification_status for r in spatial_whole}
    if len(spatial_whole_statuses) > 1:
        conflicts.append(make_conflict(
            "cf-06-spatial", "CF-06_CONFLICTING_SAME_CLASS_RECORDS",
            [r.evidence_id for r in spatial_whole], "HIGH",
            "Multiple whole-asset spatial proof evaluators disagree (VALID vs INVALID).",
        ))

    # Watermark vs declared C2PA soft-binding locator conflict (CF-07, Scenario B)
    declared_locators = {
        str(r.attributes["declared_soft_binding_locator"])
        for r in ordered
        if r.evidence_class in (EvidenceClass.CRYPTOGRAPHIC_FACT, EvidenceClass.SIGNER_ASSERTION)
        and r.verification_status == VerificationStatus.VALID
        and r.attributes.get("declared_soft_binding_locator")
    }
    wm_loc_records = [
        r for r in ordered
        if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and (
            r.attributes.get("watermark_state") == "WATERMARK_PROVENANCE_CONFLICT"
            or (
                r.verification_status == VerificationStatus.VALID
                and r.attributes.get("locator_hex")
                and declared_locators
                and str(r.attributes["locator_hex"]) not in declared_locators
            )
        )
    ]
    if wm_loc_records:
        c2pa_sb_ids = [
            r.evidence_id for r in ordered
            if r.evidence_class in (EvidenceClass.CRYPTOGRAPHIC_FACT, EvidenceClass.SIGNER_ASSERTION)
            and r.attributes.get("declared_soft_binding_locator")
        ]
        conflict_ids = c2pa_sb_ids + [r.evidence_id for r in wm_loc_records]
        if len(conflict_ids) < 2:
            for r in ordered:
                if r.evidence_id not in conflict_ids and r.evidence_class in (
                    EvidenceClass.CRYPTOGRAPHIC_FACT,
                    EvidenceClass.SIGNER_ASSERTION,
                    EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                ):
                    conflict_ids.append(r.evidence_id)
        if len(conflict_ids) >= 2:
            conflicts.append(make_conflict(
                "cf-07-wm-c2pa",
                "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH",
                conflict_ids,
                "HIGH",
                "Decoded pixel watermark locator contradicts declared C2PA soft-binding or active provenance assertion.",
            ))

    if spatial_proof == "ALL_TILES_INTACT" and forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED":
        sp_ok_ids = [
            r.evidence_id for r in ordered
            if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF
            and r.verification_status == VerificationStatus.VALID
        ]
        if sp_ok_ids and elevated_passive_ids:
            conflicts.append(make_conflict(
                "cf-08-spatial-passive",
                "CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY",
                sp_ok_ids + elevated_passive_ids,
                "MODERATE",
                "Authenticated spatial tile integrity verified intact while passive forensics flagged an elevated statistical anomaly (possible benign transform or passive false positive).",
            ))

    wm_mismatch_ids = [
        r.evidence_id for r in ordered
        if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and r.attributes.get("watermark_state") == "CURRENT_ASSET_BINDING_MISMATCH"
    ]
    if wm_mismatch_ids and clean_passive_ids:
        conflicts.append(make_conflict(
            "cf-09-wm-passive",
            "CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE",
            wm_mismatch_ids + clean_passive_ids,
            "HIGH",
            "Watermark provenance recovery found current asset hash mismatch while passive forensics showed low anomaly.",
        ))

    # Non-mutually-exclusive label construction
    labels: list[str] = []
    abstain_reasons: list[str] = []

    has_op_fail = any(r.verification_status == VerificationStatus.FAILED for r in ops)
    has_op_unsup = any(r.verification_status == VerificationStatus.UNSUPPORTED for r in ops)
    has_op_degraded = any(r.verification_status == VerificationStatus.INDETERMINATE for r in ops)

    if has_op_fail:
        labels.append("ANALYSIS_FAILED")
    if has_op_unsup or provenance_status == "UNSUPPORTED":
        labels.append("UNSUPPORTED_ASSET")
    if provenance_status in ("INVALID_BINDING", "MALFORMED_MANIFEST") or signer_trust == "REVOKED_SIGNER":
        labels.append("INVALID_PROVENANCE")
    if signer_trust in ("UNTRUSTED_SIGNER", "EXPIRED_WITHOUT_TSA"):
        labels.append("UNTRUSTED_SIGNER")
    has_untrusted_spatial_ref = any(
        r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF
        and r.trust_status in (
            TrustStatus.UNTRUSTED,
            TrustStatus.SELF_ASSERTED,
            TrustStatus.UNKNOWN,
            TrustStatus.REVOKED,
            TrustStatus.EXPIRED,
        )
        for r in ordered
    )
    has_untrusted_recovered_wm = any(
        r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and (
            r.attributes.get("watermark_state") == "REFERENCE_RECORD_UNTRUSTED"
            or r.attributes.get("recovered_reference_status") == "REFERENCE_RECORD_UNTRUSTED"
        )
        for r in ordered
    )
    if (has_untrusted_spatial_ref or has_untrusted_recovered_wm) and "UNTRUSTED_SIGNER" not in labels:
        labels.append("UNTRUSTED_SIGNER")
    if spatial_proof in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE"):
        labels.append("SPATIAL_INTEGRITY_VIOLATION")
    if conflicts:
        labels.append("CONFLICTING_EVIDENCE")
    if forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED":
        labels.append("MANIPULATION_SUSPECTED")
    if provenance_status == "VERIFIED_BINDING" and signer_trust in ("TRUSTED_REVOCATION_CHECKED", "TRUSTED_OFFLINE_UNCHECKED"):
        labels.append("VERIFIED_PROVENANCE")
    if provenance_status == "NO_PROVENANCE":
        labels.append("NO_PROVENANCE")

    # Selective abstention triggers
    if policy.abstain_on_degraded_input and (has_op_degraded or forensic_suspicion == "DEGRADED_OR_OOD_ABSTAINED"):
        abstain_reasons.append("Input degradation or out-of-distribution regime prevents reliable passive classification.")
    if any(c["conflict_code"].startswith("CF-06_") for c in conflicts) and provenance_status == "NO_PROVENANCE":
        abstain_reasons.append("Unresolved disagreement among same-class detectors without cryptographic provenance.")
    if provenance_status == "UNAVAILABLE" and forensic_suspicion == "NOT_RUN" and watermark_evidence == "WATERMARK_UNSUPPORTED_OR_NOT_RUN":
        abstain_reasons.append("No usable cryptographic, watermark, or passive evidence was available.")

    abstained = len(abstain_reasons) > 0
    if abstained:
        labels.append("ABSTAIN")
        labels.append("INSUFFICIENT_EVIDENCE")

    if not labels:
        labels.append("INSUFFICIENT_EVIDENCE")

    # Deterministic lexical precedence for primary_summary
    precedence = [
        "ANALYSIS_FAILED",
        "UNSUPPORTED_ASSET",
        "INVALID_PROVENANCE",
        "SPATIAL_INTEGRITY_VIOLATION",
        "CONFLICTING_EVIDENCE",
        "UNTRUSTED_SIGNER",
        "ABSTAIN",
        "MANIPULATION_SUSPECTED",
        "VERIFIED_PROVENANCE",
        "NO_PROVENANCE",
        "INSUFFICIENT_EVIDENCE",
    ]
    primary_summary = next((p for p in precedence if p in labels), "INSUFFICIENT_EVIDENCE")

    has_historical_ingredient_failure = any(
        r.evidence_class == EvidenceClass.SIGNER_ASSERTION
        and r.claim_type == "c2pa.ingredient_history_validation"
        and r.verification_status == VerificationStatus.INVALID
        for r in ordered
    )

    has_ambiguous_wm = any(
        r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and (
            r.attributes.get("watermark_state") == "IDENTIFIER_AMBIGUOUS"
            or r.attributes.get("registry_resolution_status") == "IDENTIFIER_AMBIGUOUS"
        )
        for r in ordered
    )
    has_recovered_wm = any(
        r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and r.attributes.get("watermark_state") in ("RECOVERED_PROVENANCE_VALIDATED", "CURRENT_ASSET_BINDING_MISMATCH")
        for r in ordered
    )

    trace.extend([
        f"Axes: provenance={provenance_status}, trust={signer_trust}, integrity={content_integrity}, spatial={spatial_proof}, watermark={watermark_evidence}, forensic={forensic_suspicion}.",
        f"Detected {len(conflicts)} conflict(s); abstained={abstained}; primary_summary={primary_summary}.",
    ])
    if has_historical_ingredient_failure:
        trace.append(
            "Recorded historical ancestor ingredient validation failure (c2pa.ingredient_history_validation); active asset signature evaluated independently."
        )
    if has_ambiguous_wm:
        trace.append(
            "Watermark locator matched multiple registry candidates (IDENTIFIER_AMBIGUOUS); withholding single-reference attribution (INV-WM-06)."
        )
    if has_recovered_wm:
        trace.append(
            "Recovered historical provenance via offline watermark lookup; current asset hard-binding evaluated independently (INV-WM-04)."
        )

    extra_lims = []
    if has_untrusted_spatial_ref:
        extra_lims.append("Spatial integrity reference came from an untrusted or unverified signer (INV-SP-06).")
    if has_untrusted_recovered_wm:
        extra_lims.append("Watermark registry recovered historical credentials from an untrusted or unverified signer (INV-WM-04).")
    if has_ambiguous_wm:
        extra_lims.append("Decoded watermark locator matched ambiguous local registry entries; provenance attribution withheld (INV-WM-06).")
    if any(
        r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF
        and isinstance(r.attributes.get("spatial_coverage"), (int, float))
        and 0.0 < float(r.attributes["spatial_coverage"]) < 1.0
        for r in ordered
    ):
        extra_lims.append("Partial spatial proof covered only queried tiles; remaining tiles carry UNKNOWN_REGION status (INV-SP-03).")
    for r in ordered:
        extra_lims.extend(r.limitations)
    limitations = build_limitations(
        provenance_status=provenance_status,
        signer_trust=signer_trust,
        spatial_proof=spatial_proof,
        forensic_suspicion=forensic_suspicion,
        abstained=abstained,
        extra_limitations=extra_lims,
    )

    # Deterministic report_id derived from canonical inputs (no wall-clock randomness)
    digest_input = "|".join(r.evidence_id for r in ordered) + f"|{asset_id}|{policy.policy_version}"
    rep_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]

    return {
        "schema_version": "cryptolens.verification_report.v1",
        "report_id": f"rep-{rep_hash}",
        "asset_id": asset_id,
        "generated_at": ordered[-1].observed_at,
        "policy_version": policy.policy_version,
        "execution_environment": ordered[0].execution_environment.to_dict(),
        "observations": [r.to_dict() for r in ordered],
        "axes": {
            "provenance_status": provenance_status,
            "signer_trust": signer_trust,
            "content_integrity": content_integrity,
            "spatial_proof": spatial_proof,
            "watermark_evidence": watermark_evidence,
            "forensic_suspicion": forensic_suspicion,
        },
        "summary_labels": labels,
        "primary_summary": primary_summary,
        "conflicts": conflicts,
        "abstention": {
            "abstained": abstained,
            "reasons": abstain_reasons,
        },
        "decision_trace": trace,
        "limitations": limitations,
    }
