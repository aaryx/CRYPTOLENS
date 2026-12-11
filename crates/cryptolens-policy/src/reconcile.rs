use cryptolens_types::{
    sha256_prefixed, AbstentionInfo, ConflictRecord, CryptolensError, EvidenceClass,
    EvidenceRecord, ExecutionMode, PolicyConfig, ProvenanceAxes, SpatialReferenceMode,
    SubjectScope, TrustStatus, VerificationReport, VerificationStatus,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn eval_provenance_axes(records: &[EvidenceRecord]) -> (&'static str, &'static str, bool) {
    let crypto: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::CryptographicFact)
        .collect();
    let assertions: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::SignerAssertion)
        .collect();

    let claims_human = assertions.iter().any(|r| {
        r.verification_status == VerificationStatus::Valid
            && r.attributes
                .get("digital_source_type")
                .and_then(|v| v.as_str())
                .is_some_and(|s| matches!(s, "digitalCapture" | "human_capture"))
    });

    if crypto.is_empty() {
        return ("NO_PROVENANCE", "NO_HARD_BINDING", claims_human);
    }

    let statuses: BTreeSet<VerificationStatus> =
        crypto.iter().map(|r| r.verification_status).collect();
    if statuses.contains(&VerificationStatus::Invalid) {
        ("INVALID_BINDING", "HARD_BINDING_BROKEN", claims_human)
    } else if statuses.contains(&VerificationStatus::Failed) {
        ("MALFORMED_MANIFEST", "NO_HARD_BINDING", claims_human)
    } else if statuses.len() == 1 && statuses.contains(&VerificationStatus::Absent) {
        ("NO_PROVENANCE", "NO_HARD_BINDING", claims_human)
    } else if statuses.contains(&VerificationStatus::Unsupported) {
        ("UNSUPPORTED", "NO_HARD_BINDING", claims_human)
    } else if statuses.contains(&VerificationStatus::Unavailable) {
        ("UNAVAILABLE", "NO_HARD_BINDING", claims_human)
    } else if statuses.contains(&VerificationStatus::Valid) {
        ("VERIFIED_BINDING", "HARD_BINDING_INTACT", claims_human)
    } else {
        ("UNAVAILABLE", "NO_HARD_BINDING", claims_human)
    }
}

fn eval_signer_trust(
    records: &[EvidenceRecord],
    provenance_status: &str,
    policy: &PolicyConfig,
) -> &'static str {
    if matches!(
        provenance_status,
        "NO_PROVENANCE" | "UNSUPPORTED" | "UNAVAILABLE" | "MALFORMED_MANIFEST"
    ) {
        return "NOT_APPLICABLE";
    }

    let trust_obs: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::TrustPolicyObservation)
        .collect();
    if trust_obs.is_empty() {
        return "UNTRUSTED_SIGNER";
    }

    let states: BTreeSet<TrustStatus> = trust_obs.iter().map(|r| r.trust_status).collect();
    if states.contains(&TrustStatus::Revoked) {
        return "REVOKED_SIGNER";
    }
    if states.contains(&TrustStatus::Expired) {
        return "EXPIRED_WITHOUT_TSA";
    }
    if states.contains(&TrustStatus::Untrusted)
        || states.contains(&TrustStatus::Unknown)
        || states.contains(&TrustStatus::SelfAsserted)
    {
        return "UNTRUSTED_SIGNER";
    }
    if states.contains(&TrustStatus::TrustedOfflineUnchecked)
        || trust_obs.iter().any(|r| {
            r.execution_environment.mode == ExecutionMode::OfflineStrict
                && r.verification_status == VerificationStatus::Indeterminate
        })
    {
        return "TRUSTED_OFFLINE_UNCHECKED";
    }
    if states.contains(&TrustStatus::TrustedVerified)
        && trust_obs
            .iter()
            .all(|r| r.verification_status == VerificationStatus::Valid)
    {
        if policy.mode == ExecutionMode::OfflineStrict
            && policy.require_revocation_check_for_full_trust
            && trust_obs.iter().any(|r| {
                r.attributes
                    .get("revocation_checked")
                    .and_then(serde_json::Value::as_bool)
                    != Some(true)
            })
        {
            return "TRUSTED_OFFLINE_UNCHECKED";
        }
        return "TRUSTED_REVOCATION_CHECKED";
    }
    "UNTRUSTED_SIGNER"
}

fn eval_spatial(records: &[EvidenceRecord]) -> &'static str {
    let spatial: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::SpatialIntegrityProof)
        .collect();
    if spatial.is_empty() {
        return "NOT_AVAILABLE";
    }
    let invalid: Vec<&&EvidenceRecord> = spatial
        .iter()
        .filter(|r| r.verification_status == VerificationStatus::Invalid)
        .collect();
    if !invalid.is_empty() {
        if invalid
            .iter()
            .any(|r| r.subject_region.reference_mode == Some(SpatialReferenceMode::RootOnly))
        {
            return "ROOT_ONLY_BROKEN_UNLOCALIZABLE";
        }
        return "SPATIAL_VIOLATION_LOCALIZED";
    }
    if spatial.iter().any(|r| {
        matches!(
            r.verification_status,
            VerificationStatus::Failed | VerificationStatus::Unavailable
        )
    }) {
        return "PROOF_MISSING_OR_MALFORMED";
    }
    let valid: Vec<&&EvidenceRecord> = spatial
        .iter()
        .filter(|r| r.verification_status == VerificationStatus::Valid)
        .collect();
    if !valid.is_empty() {
        if valid
            .iter()
            .all(|r| r.subject_region.reference_mode == Some(SpatialReferenceMode::RootOnly))
        {
            return "ROOT_ONLY_INTACT";
        }
        return "ALL_TILES_INTACT";
    }
    "PROOF_MISSING_OR_MALFORMED"
}

fn eval_watermark(records: &[EvidenceRecord], policy: &PolicyConfig) -> &'static str {
    let wms: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::WatermarkOutput)
        .collect();
    if wms.is_empty()
        || wms.iter().all(|r| {
            matches!(
                r.verification_status,
                VerificationStatus::Unsupported
                    | VerificationStatus::Unavailable
                    | VerificationStatus::Failed
            )
        })
    {
        return "WATERMARK_UNSUPPORTED_OR_NOT_RUN";
    }
    for r in wms {
        if r.verification_status == VerificationStatus::Valid {
            let fpr_ok = r
                .calibration
                .as_ref()
                .and_then(|c| c.empirical_fpr)
                .is_none_or(|f| f <= policy.watermark_max_fpr);
            if fpr_ok {
                if r.attributes.get("watermark_kind").and_then(|v| v.as_str())
                    == Some("ai_generated")
                {
                    return "AI_WATERMARK_DETECTED";
                }
                return "PROVENANCE_WATERMARK_DETECTED";
            }
        }
    }
    "NO_WATERMARK_DETECTED"
}

fn eval_passive(records: &[EvidenceRecord], policy: &PolicyConfig) -> &'static str {
    let passive: Vec<&EvidenceRecord> = records
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::PassiveForensicPrediction)
        .collect();
    if passive.is_empty() {
        return "NOT_RUN";
    }
    if passive
        .iter()
        .any(|r| r.verification_status == VerificationStatus::Indeterminate)
    {
        return "DEGRADED_OR_OOD_ABSTAINED";
    }
    if passive.iter().all(|r| {
        matches!(
            r.verification_status,
            VerificationStatus::Unsupported
                | VerificationStatus::Unavailable
                | VerificationStatus::Failed
        )
    }) {
        return "NOT_RUN";
    }
    let mut elevated = false;
    for r in passive {
        let loc_elevated = r
            .attributes
            .get("localization_status")
            .and_then(|v| v.as_str())
            == Some("PASSIVE_ANOMALY_OBSERVED");
        if r.verification_status == VerificationStatus::Valid {
            if loc_elevated
                || r.calibration
                    .as_ref()
                    .and_then(|c| c.score)
                    .is_some_and(|score| {
                        let thresh = r
                            .calibration
                            .as_ref()
                            .and_then(|c| c.threshold_applied)
                            .unwrap_or(policy.passive_suspicion_threshold);
                        score >= thresh
                    })
            {
                elevated = true;
            }
        } else if r.verification_status == VerificationStatus::Invalid {
            elevated = true;
        }
    }
    if elevated {
        "ELEVATED_ANOMALY_CALIBRATED"
    } else {
        "LOW_ANOMALY"
    }
}

fn make_conflict(
    conflict_id: &str,
    code: &str,
    mut evidence_ids: Vec<String>,
    severity: &str,
    explanation: &str,
) -> ConflictRecord {
    evidence_ids.sort();
    ConflictRecord {
        conflict_id: conflict_id.to_string(),
        conflict_code: code.to_string(),
        evidence_ids,
        severity: severity.to_string(),
        explanation: explanation.to_string(),
    }
}

/// Deterministic paraconsistent reconciliation engine matching `cryptolens_ref.reconciliation`.
pub fn reconcile(
    records: &[EvidenceRecord],
    policy: &PolicyConfig,
) -> Result<VerificationReport, CryptolensError> {
    policy.validate()?;
    if records.is_empty() {
        return Err(CryptolensError::PolicyViolation(
            "at least one EvidenceRecord is required".into(),
        ));
    }

    let mut ordered: Vec<EvidenceRecord> = records.to_vec();
    ordered.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));

    let mut seen_ids = BTreeSet::new();
    let mut asset_ids = BTreeSet::new();
    for r in &ordered {
        r.validate()?;
        if !seen_ids.insert(r.evidence_id.clone()) {
            return Err(CryptolensError::PolicyViolation(format!(
                "duplicate evidence_id: {}",
                r.evidence_id
            )));
        }
        asset_ids.insert(r.asset_id.clone());
        if r.policy_version != policy.policy_version {
            return Err(CryptolensError::PolicyViolation(format!(
                "policy_version mismatch on {}: {} != {}",
                r.evidence_id, r.policy_version, policy.policy_version
            )));
        }
        if policy.mode == ExecutionMode::OfflineStrict
            && r.execution_environment.network_egress_allowed
        {
            return Err(CryptolensError::PolicyViolation(format!(
                "offline_strict rejects record {} executed with network egress enabled",
                r.evidence_id
            )));
        }
    }
    if asset_ids.len() != 1 {
        return Err(CryptolensError::PolicyViolation(
            "mismatched asset_id across evidence records".into(),
        ));
    }

    let asset_id = ordered[0].asset_id.clone();
    let generated_at = ordered[ordered.len() - 1].observed_at.clone();
    let exec_env = ordered[0].execution_environment.clone();

    let (provenance_status, content_integrity, claims_human) = eval_provenance_axes(&ordered);
    let signer_trust = eval_signer_trust(&ordered, provenance_status, policy);
    let spatial_proof = eval_spatial(&ordered);
    let watermark_evidence = eval_watermark(&ordered, policy);
    let forensic_suspicion = eval_passive(&ordered, policy);

    let mut conflicts = Vec::new();
    let crypto_valid_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::CryptographicFact
                && r.verification_status == VerificationStatus::Valid
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    let crypto_invalid_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::CryptographicFact
                && r.verification_status == VerificationStatus::Invalid
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    let human_assertion_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::SignerAssertion
                && r.verification_status == VerificationStatus::Valid
                && r.attributes
                    .get("digital_source_type")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| matches!(s, "digitalCapture" | "human_capture"))
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    let ai_wm_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::WatermarkOutput
                && r.verification_status == VerificationStatus::Valid
                && r.attributes.get("watermark_kind").and_then(|v| v.as_str())
                    == Some("ai_generated")
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    let clean_passive_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::PassiveForensicPrediction
                && r.verification_status == VerificationStatus::Valid
                && r.attributes
                    .get("localization_status")
                    .and_then(|v| v.as_str())
                    != Some("PASSIVE_ANOMALY_OBSERVED")
                && r.calibration
                    .as_ref()
                    .and_then(|c| c.score)
                    .is_some_and(|s| {
                        let t = r
                            .calibration
                            .as_ref()
                            .and_then(|c| c.threshold_applied)
                            .unwrap_or(policy.passive_suspicion_threshold);
                        s < t
                    })
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    let elevated_passive_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::PassiveForensicPrediction
                && (r.verification_status == VerificationStatus::Invalid
                    || (r.verification_status == VerificationStatus::Valid
                        && (r
                            .attributes
                            .get("localization_status")
                            .and_then(|v| v.as_str())
                            == Some("PASSIVE_ANOMALY_OBSERVED")
                            || r.calibration
                                .as_ref()
                                .and_then(|c| c.score)
                                .is_some_and(|s| {
                                    let t = r
                                        .calibration
                                        .as_ref()
                                        .and_then(|c| c.threshold_applied)
                                        .unwrap_or(policy.passive_suspicion_threshold);
                                    s >= t
                                }))))
        })
        .map(|r| r.evidence_id.clone())
        .collect();

    if provenance_status == "VERIFIED_BINDING"
        && claims_human
        && watermark_evidence == "AI_WATERMARK_DETECTED"
    {
        let mut ids = human_assertion_ids.clone();
        ids.extend(ai_wm_ids.clone());
        conflicts.push(make_conflict(
            "cf-01",
            "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK",
            ids,
            "CRITICAL",
            "Cryptographic C2PA manifest claims human capture while pixel watermark asserts AI generation.",
        ));
    }

    if content_integrity == "HARD_BINDING_BROKEN"
        && (!clean_passive_ids.is_empty() || watermark_evidence == "PROVENANCE_WATERMARK_DETECTED")
    {
        let mut ids = crypto_invalid_ids.clone();
        ids.extend(clean_passive_ids.clone());
        for r in &ordered {
            if r.evidence_class == EvidenceClass::WatermarkOutput
                && r.verification_status == VerificationStatus::Valid
            {
                ids.push(r.evidence_id.clone());
            }
        }
        conflicts.push(make_conflict(
            "cf-02",
            "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM",
            ids,
            "CRITICAL",
            "Cryptographic hard binding failed; clean passive or watermark hints cannot override integrity failure.",
        ));
    }

    if provenance_status == "VERIFIED_BINDING"
        && matches!(
            signer_trust,
            "TRUSTED_REVOCATION_CHECKED" | "TRUSTED_OFFLINE_UNCHECKED"
        )
        && forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED"
    {
        let mut ids = crypto_valid_ids.clone();
        ids.extend(elevated_passive_ids.clone());
        conflicts.push(make_conflict(
            "cf-03",
            "CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY",
            ids,
            "HIGH",
            "Cryptographic binding is intact under a recognized trust anchor, yet passive forensics flagged an anomaly (possible pre-signing edit or false positive).",
        ));
    }

    if matches!(
        spatial_proof,
        "SPATIAL_VIOLATION_LOCALIZED" | "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
    ) && !clean_passive_ids.is_empty()
    {
        let mut ids: Vec<String> = ordered
            .iter()
            .filter(|r| {
                r.evidence_class == EvidenceClass::SpatialIntegrityProof
                    && r.verification_status == VerificationStatus::Invalid
            })
            .map(|r| r.evidence_id.clone())
            .collect();
        ids.extend(clean_passive_ids.clone());
        conflicts.push(make_conflict(
            "cf-04",
            "CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE",
            ids,
            "CRITICAL",
            "Authenticated spatial integrity check detected modification despite low passive anomaly score.",
        ));
    }

    let mut passive_cats = BTreeSet::new();
    for r in &ordered {
        if r.evidence_class == EvidenceClass::PassiveForensicPrediction
            && matches!(
                r.verification_status,
                VerificationStatus::Valid | VerificationStatus::Invalid
            )
        {
            if elevated_passive_ids.contains(&r.evidence_id) {
                passive_cats.insert("elevated");
            } else {
                passive_cats.insert("clean");
            }
        }
    }
    if passive_cats.len() > 1 {
        let mut ids = clean_passive_ids.clone();
        ids.extend(elevated_passive_ids.clone());
        conflicts.push(make_conflict(
            "cf-06",
            "CF-06_CONFLICTING_PASSIVE_DETECTORS",
            ids,
            "MODERATE",
            "Multiple passive forensic detectors disagree on manipulation suspicion.",
        ));
    }

    let spatial_whole: Vec<&EvidenceRecord> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::SpatialIntegrityProof
                && r.subject_region.scope == SubjectScope::WholeAsset
                && matches!(
                    r.verification_status,
                    VerificationStatus::Valid | VerificationStatus::Invalid
                )
        })
        .collect();
    let spatial_statuses: BTreeSet<VerificationStatus> = spatial_whole
        .iter()
        .map(|r| r.verification_status)
        .collect();
    if spatial_statuses.len() > 1 {
        conflicts.push(make_conflict(
            "cf-06-spatial",
            "CF-06_CONFLICTING_SAME_CLASS_RECORDS",
            spatial_whole
                .iter()
                .map(|r| r.evidence_id.clone())
                .collect(),
            "HIGH",
            "Multiple whole-asset spatial proof evaluators disagree (VALID vs INVALID).",
        ));
    }

    let declared_locators: BTreeSet<&str> = ordered
        .iter()
        .filter(|r| {
            matches!(
                r.evidence_class,
                EvidenceClass::CryptographicFact | EvidenceClass::SignerAssertion
            ) && r.verification_status == VerificationStatus::Valid
        })
        .filter_map(|r| {
            r.attributes
                .get("declared_soft_binding_locator")
                .and_then(|v| v.as_str())
        })
        .collect();
    let wm_loc_conflicts: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::WatermarkOutput
                && (r.attributes.get("watermark_state").and_then(|v| v.as_str())
                    == Some("WATERMARK_PROVENANCE_CONFLICT")
                    || (r.verification_status == VerificationStatus::Valid
                        && !declared_locators.is_empty()
                        && r.attributes
                            .get("locator_hex")
                            .and_then(|v| v.as_str())
                            .is_some_and(|loc| !declared_locators.contains(loc))))
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    if !wm_loc_conflicts.is_empty() {
        let mut ids: Vec<String> = ordered
            .iter()
            .filter(|r| {
                matches!(
                    r.evidence_class,
                    EvidenceClass::CryptographicFact | EvidenceClass::SignerAssertion
                ) && r
                    .attributes
                    .get("declared_soft_binding_locator")
                    .and_then(|v| v.as_str())
                    .is_some()
            })
            .map(|r| r.evidence_id.clone())
            .collect();
        ids.extend(wm_loc_conflicts);
        if ids.len() < 2 {
            for r in &ordered {
                if !ids.contains(&r.evidence_id)
                    && matches!(
                        r.evidence_class,
                        EvidenceClass::CryptographicFact
                            | EvidenceClass::SignerAssertion
                            | EvidenceClass::SpatialIntegrityProof
                    )
                {
                    ids.push(r.evidence_id.clone());
                }
            }
        }
        if ids.len() >= 2 {
            conflicts.push(make_conflict(
                "cf-07-wm-c2pa",
                "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH",
                ids,
                "HIGH",
                "Decoded pixel watermark locator contradicts declared C2PA soft-binding or active provenance assertion.",
            ));
        }
    }

    if spatial_proof == "ALL_TILES_INTACT" && forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED" {
        let mut ids: Vec<String> = ordered
            .iter()
            .filter(|r| {
                r.evidence_class == EvidenceClass::SpatialIntegrityProof
                    && r.verification_status == VerificationStatus::Valid
            })
            .map(|r| r.evidence_id.clone())
            .collect();
        if !ids.is_empty() && !elevated_passive_ids.is_empty() {
            ids.extend(elevated_passive_ids.clone());
            conflicts.push(make_conflict(
                "cf-08-spatial-passive",
                "CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY",
                ids,
                "MODERATE",
                "Authenticated spatial tile integrity verified intact while passive forensics flagged an elevated statistical anomaly (possible benign transform or passive false positive).",
            ));
        }
    }

    let wm_mismatch_ids: Vec<String> = ordered
        .iter()
        .filter(|r| {
            r.evidence_class == EvidenceClass::WatermarkOutput
                && r.attributes.get("watermark_state").and_then(|v| v.as_str())
                    == Some("CURRENT_ASSET_BINDING_MISMATCH")
        })
        .map(|r| r.evidence_id.clone())
        .collect();
    if !wm_mismatch_ids.is_empty() && !clean_passive_ids.is_empty() {
        let mut ids = wm_mismatch_ids;
        ids.extend(clean_passive_ids.clone());
        conflicts.push(make_conflict(
            "cf-09-wm-passive",
            "CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE",
            ids,
            "HIGH",
            "Watermark provenance recovery found current asset hash mismatch while passive forensics showed low anomaly.",
        ));
    }

    let ops: Vec<&EvidenceRecord> = ordered
        .iter()
        .filter(|r| r.evidence_class == EvidenceClass::OperationalState)
        .collect();
    let has_op_fail = ops
        .iter()
        .any(|r| r.verification_status == VerificationStatus::Failed);
    let has_op_unsup = ops
        .iter()
        .any(|r| r.verification_status == VerificationStatus::Unsupported);
    let has_op_degraded = ops
        .iter()
        .any(|r| r.verification_status == VerificationStatus::Indeterminate);

    let mut labels = Vec::new();
    if has_op_fail {
        labels.push("ANALYSIS_FAILED".to_string());
    }
    if has_op_unsup || provenance_status == "UNSUPPORTED" {
        labels.push("UNSUPPORTED_ASSET".to_string());
    }
    if matches!(provenance_status, "INVALID_BINDING" | "MALFORMED_MANIFEST")
        || signer_trust == "REVOKED_SIGNER"
    {
        labels.push("INVALID_PROVENANCE".to_string());
    }
    if matches!(signer_trust, "UNTRUSTED_SIGNER" | "EXPIRED_WITHOUT_TSA") {
        labels.push("UNTRUSTED_SIGNER".to_string());
    }
    let has_untrusted_spatial_ref = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::SpatialIntegrityProof
            && matches!(
                r.trust_status,
                TrustStatus::Untrusted
                    | TrustStatus::SelfAsserted
                    | TrustStatus::Unknown
                    | TrustStatus::Revoked
                    | TrustStatus::Expired
            )
    });
    let has_untrusted_recovered_wm = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::WatermarkOutput
            && (r.attributes.get("watermark_state").and_then(|v| v.as_str())
                == Some("REFERENCE_RECORD_UNTRUSTED")
                || r.attributes
                    .get("recovered_reference_status")
                    .and_then(|v| v.as_str())
                    == Some("REFERENCE_RECORD_UNTRUSTED"))
    });
    if (has_untrusted_spatial_ref || has_untrusted_recovered_wm)
        && !labels.iter().any(|l| l == "UNTRUSTED_SIGNER")
    {
        labels.push("UNTRUSTED_SIGNER".to_string());
    }
    if matches!(
        spatial_proof,
        "SPATIAL_VIOLATION_LOCALIZED" | "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
    ) {
        labels.push("SPATIAL_INTEGRITY_VIOLATION".to_string());
    }
    if !conflicts.is_empty() {
        labels.push("CONFLICTING_EVIDENCE".to_string());
    }
    if forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED" {
        labels.push("MANIPULATION_SUSPECTED".to_string());
    }
    if provenance_status == "VERIFIED_BINDING"
        && matches!(
            signer_trust,
            "TRUSTED_REVOCATION_CHECKED" | "TRUSTED_OFFLINE_UNCHECKED"
        )
    {
        labels.push("VERIFIED_PROVENANCE".to_string());
    }
    if provenance_status == "NO_PROVENANCE" {
        labels.push("NO_PROVENANCE".to_string());
    }

    let mut abstain_reasons = Vec::new();
    if policy.abstain_on_degraded_input
        && (has_op_degraded || forensic_suspicion == "DEGRADED_OR_OOD_ABSTAINED")
    {
        abstain_reasons.push(
            "Input degradation or out-of-distribution regime prevents reliable passive classification."
                .to_string(),
        );
    }
    if conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-06_"))
        && provenance_status == "NO_PROVENANCE"
    {
        abstain_reasons.push(
            "Unresolved disagreement among same-class detectors without cryptographic provenance."
                .to_string(),
        );
    }
    if provenance_status == "UNAVAILABLE"
        && forensic_suspicion == "NOT_RUN"
        && watermark_evidence == "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
    {
        abstain_reasons.push(
            "No usable cryptographic, watermark, or passive evidence was available.".to_string(),
        );
    }

    let abstained = !abstain_reasons.is_empty();
    if abstained {
        labels.push("ABSTAIN".to_string());
        if !labels.iter().any(|l| l == "INSUFFICIENT_EVIDENCE") {
            labels.push("INSUFFICIENT_EVIDENCE".to_string());
        }
    }
    if labels.is_empty() {
        labels.push("INSUFFICIENT_EVIDENCE".to_string());
    }

    let precedence = [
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
    ];
    let primary_summary = precedence
        .iter()
        .find(|&&p| labels.iter().any(|l| l == p))
        .copied()
        .unwrap_or("INSUFFICIENT_EVIDENCE")
        .to_string();

    let has_historical_ingredient_failure = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::SignerAssertion
            && r.claim_type == "c2pa.ingredient_history_validation"
            && r.verification_status == VerificationStatus::Invalid
    });

    let has_ambiguous_wm = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::WatermarkOutput
            && (r.attributes.get("watermark_state").and_then(|v| v.as_str())
                == Some("IDENTIFIER_AMBIGUOUS")
                || r.attributes
                    .get("registry_resolution_status")
                    .and_then(|v| v.as_str())
                    == Some("IDENTIFIER_AMBIGUOUS"))
    });
    let has_recovered_wm = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::WatermarkOutput
            && matches!(
                r.attributes.get("watermark_state").and_then(|v| v.as_str()),
                Some("RECOVERED_PROVENANCE_VALIDATED" | "CURRENT_ASSET_BINDING_MISMATCH")
            )
    });

    let mut trace = vec![
        format!(
            "Evaluated {} typed evidence records under policy {} ({:?}).",
            ordered.len(),
            policy.policy_version,
            policy.mode
        ),
        format!(
            "Axes: provenance={provenance_status}, trust={signer_trust}, integrity={content_integrity}, spatial={spatial_proof}, watermark={watermark_evidence}, forensic={forensic_suspicion}."
        ),
        format!(
            "Detected {} conflict(s); abstained={abstained}; primary_summary={primary_summary}.",
            conflicts.len()
        ),
    ];
    if has_historical_ingredient_failure {
        trace.push(
            "Recorded historical ancestor ingredient validation failure (c2pa.ingredient_history_validation); active asset signature evaluated independently."
                .to_string(),
        );
    }
    if has_ambiguous_wm {
        trace.push(
            "Watermark locator matched multiple registry candidates (IDENTIFIER_AMBIGUOUS); withholding single-reference attribution (INV-WM-06)."
                .to_string(),
        );
    }
    if has_recovered_wm {
        trace.push(
            "Recovered historical provenance via offline watermark lookup; current asset hard-binding evaluated independently (INV-WM-04)."
                .to_string(),
        );
    }

    let mut limitations = vec![
        "Automated media verification cannot establish real-world truthfulness of depicted scenes (Rule 6)."
            .to_string(),
    ];
    if provenance_status == "NO_PROVENANCE" {
        limitations.push(
            "Missing provenance metadata is not evidence of manipulation (Rule 7).".to_string(),
        );
    }
    if signer_trust == "TRUSTED_OFFLINE_UNCHECKED" {
        limitations.push(
            "Offline verification mode could not check live OCSP/CRL certificate revocation after bundle issuance."
                .to_string(),
        );
    }
    if spatial_proof == "ROOT_ONLY_BROKEN_UNLOCALIZABLE" {
        limitations.push(
            "ROOT_ONLY spatial verification lacks authenticated tile leaf hashes or sibling proofs and cannot localize modified regions."
                .to_string(),
        );
    }
    if has_untrusted_spatial_ref {
        limitations.push(
            "Spatial integrity reference came from an untrusted or unverified signer (INV-SP-06)."
                .to_string(),
        );
    }
    if has_untrusted_recovered_wm {
        limitations.push(
            "Watermark registry recovered historical credentials from an untrusted or unverified signer (INV-WM-04)."
                .to_string(),
        );
    }
    if has_ambiguous_wm {
        limitations.push(
            "Decoded watermark locator matched ambiguous local registry entries; provenance attribution withheld (INV-WM-06)."
                .to_string(),
        );
    }
    if ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::SpatialIntegrityProof
            && r.attributes
                .get("spatial_coverage")
                .and_then(serde_json::Value::as_f64)
                .is_some_and(|cov| cov < 1.0 && cov > 0.0)
    }) {
        limitations.push(
            "Partial spatial proof covered only queried tiles; remaining tiles carry UNKNOWN_REGION status (INV-SP-03)."
                .to_string(),
        );
    }
    if matches!(
        forensic_suspicion,
        "LOW_ANOMALY" | "ELEVATED_ANOMALY_CALIBRATED"
    ) {
        limitations.push(
            "Passive forensic signals are statistical indicators, never cryptographic proof (Rule 8)."
                .to_string(),
        );
    }
    if abstained {
        limitations.push(
            "Verification abstained on inconclusive or degraded evidence to avoid misleading certainty."
                .to_string(),
        );
    }
    for r in &ordered {
        for item in &r.limitations {
            if !limitations.contains(item) {
                limitations.push(item.clone());
            }
        }
    }

    let joined_ids: Vec<&str> = ordered.iter().map(|r| r.evidence_id.as_str()).collect();
    let digest_input = format!(
        "{}|{}|{}",
        joined_ids.join("|"),
        asset_id,
        policy.policy_version
    );
    let _ = sha256_prefixed(digest_input.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(digest_input.as_bytes());
    let rep_hash = hex::encode(hasher.finalize());
    let report_id = format!("rep-{}", &rep_hash[..16]);

    Ok(VerificationReport {
        schema_version: "cryptolens.verification_report.v1".to_string(),
        report_id,
        asset_id,
        generated_at,
        policy_version: policy.policy_version.clone(),
        execution_environment: exec_env,
        observations: ordered,
        axes: ProvenanceAxes {
            provenance_status: provenance_status.to_string(),
            signer_trust: signer_trust.to_string(),
            content_integrity: content_integrity.to_string(),
            spatial_proof: spatial_proof.to_string(),
            watermark_evidence: watermark_evidence.to_string(),
            forensic_suspicion: forensic_suspicion.to_string(),
        },
        summary_labels: labels,
        primary_summary,
        conflicts,
        abstention: AbstentionInfo {
            abstained,
            reasons: abstain_reasons,
        },
        decision_trace: trace,
        limitations,
    })
}
