use crate::dependency_graph::{analyze_evidence_dependencies, DependencyGraphAnalysis};
use crate::reconcile;
use cryptolens_types::{
    CryptolensError, EvidenceClass, EvidenceRecord, PolicyConfig, TrustStatus, VerificationReport,
    VerificationStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BelnapState {
    SupportedOnly,
    OpposedOnly,
    BothSupportedAndOpposed,
    Neither,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Predicate {
    CurrentHardBindingIntact,
    HistoricalLineageIntact,
    SignerCredentialTrusted,
    DeclaredOriginHumanCapture,
    DeclaredOriginSynthetic,
    SpatialReferenceMatch,
    WatermarkLocatorRecovered,
    WatermarkRegistryBound,
    PassiveVisualAnomaly,
    OperationalPipelineHealthy,
}

impl Predicate {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CurrentHardBindingIntact => "CURRENT_HARD_BINDING_INTACT",
            Self::HistoricalLineageIntact => "HISTORICAL_LINEAGE_INTACT",
            Self::SignerCredentialTrusted => "SIGNER_CREDENTIAL_TRUSTED",
            Self::DeclaredOriginHumanCapture => "DECLARED_ORIGIN_HUMAN_CAPTURE",
            Self::DeclaredOriginSynthetic => "DECLARED_ORIGIN_SYNTHETIC",
            Self::SpatialReferenceMatch => "SPATIAL_REFERENCE_MATCH",
            Self::WatermarkLocatorRecovered => "WATERMARK_LOCATOR_RECOVERED",
            Self::WatermarkRegistryBound => "WATERMARK_REGISTRY_BOUND",
            Self::PassiveVisualAnomaly => "PASSIVE_VISUAL_ANOMALY",
            Self::OperationalPipelineHealthy => "OPERATIONAL_PIPELINE_HEALTHY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimStateV2 {
    pub claim_id: String,
    pub predicate: String,
    pub subject_id: String,
    pub asset_id: String,
    pub reference_id: Option<String>,
    pub temporal_scope: String,
    pub spatial_scope: String,
    pub epistemic_tier: String,
    pub belnap_state: BelnapState,
    pub independent_support_count: usize,
    pub independent_oppose_count: usize,
    pub raw_support_count: usize,
    pub raw_oppose_count: usize,
    pub unavailable_count: usize,
    pub abstained_count: usize,
    pub source_evidence_ids: Vec<String>,
    pub independence_groups: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscrepancyRecordV2 {
    pub rule_code: String,
    pub discrepancy_class: String,
    pub severity: String,
    pub is_logical_contradiction: bool,
    pub involved_evidence_ids: Vec<String>,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveDecisionV2 {
    pub decision: String,
    pub coverage_eligible: bool,
    pub abstention_triggered: bool,
    pub abstention_reasons: Vec<String>,
    pub established_integrity_violations_preserved: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FusionReportV2 {
    pub schema_version: String,
    pub policy_version: String,
    pub asset_id: String,
    pub dependency_graph: DependencyGraphAnalysis,
    pub claim_states: Vec<ClaimStateV2>,
    pub discrepancies: Vec<DiscrepancyRecordV2>,
    pub selective_decision: SelectiveDecisionV2,
    pub v1_compatibility_report: VerificationReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vote {
    Supports,
    Opposes,
    Unavailable,
    Abstained,
}

fn scope_str(rec: &EvidenceRecord) -> &'static str {
    match rec.subject_region.scope {
        cryptolens_types::SubjectScope::WholeAsset => "WHOLE_ASSET",
        cryptolens_types::SubjectScope::TileSet => "TILE_SET",
        cryptolens_types::SubjectScope::PixelMask => "PIXEL_MASK",
        cryptolens_types::SubjectScope::MetadataBox => "METADATA_BOX",
        cryptolens_types::SubjectScope::FrameRange => "FRAME_RANGE",
    }
}

fn tier_str(c: EvidenceClass) -> &'static str {
    match c {
        EvidenceClass::CryptographicFact => "CRYPTOGRAPHIC_FACT",
        EvidenceClass::SignerAssertion => "SIGNER_ASSERTION",
        EvidenceClass::TrustPolicyObservation => "TRUST_POLICY_OBSERVATION",
        EvidenceClass::SpatialIntegrityProof => "SPATIAL_INTEGRITY_PROOF",
        EvidenceClass::WatermarkOutput => "WATERMARK_OUTPUT",
        EvidenceClass::PassiveForensicPrediction => "PASSIVE_FORENSIC_PREDICTION",
        EvidenceClass::OperationalState => "OPERATIONAL_STATE",
    }
}

fn classify_conflict_code(rule_code: &str) -> (&'static str, bool) {
    if rule_code.starts_with("CF-01_")
        || rule_code.starts_with("CF-05_")
        || rule_code.starts_with("CF-07_")
    {
        ("FORMAL_CONTRADICTION", true)
    } else if rule_code.starts_with("CF-03_") || rule_code.starts_with("CF-08_") {
        ("SCOPE_DIFFERENCE_NON_CONTRADICTORY", false)
    } else if rule_code.starts_with("CF-02_")
        || rule_code.starts_with("CF-04_")
        || rule_code.starts_with("CF-06_")
        || rule_code.starts_with("CF-09_")
    {
        ("CROSS_SIGNAL_DISCREPANCY", false)
    } else if rule_code.starts_with("OP-") {
        ("OPERATIONAL_INCONSISTENCY", false)
    } else if rule_code.starts_with("TP-") {
        ("TRUST_POLICY_VIOLATION", false)
    } else {
        ("CROSS_SIGNAL_DISCREPANCY", false)
    }
}

fn votes_for_record(
    rec: &EvidenceRecord,
    policy: &PolicyConfig,
) -> Vec<(Predicate, &'static str, Vote)> {
    let mut out = Vec::new();
    let vs = rec.verification_status;
    match rec.evidence_class {
        EvidenceClass::CryptographicFact => {
            let v = match vs {
                VerificationStatus::Valid => Vote::Supports,
                VerificationStatus::Invalid => Vote::Opposes,
                _ => Vote::Unavailable,
            };
            out.push((Predicate::CurrentHardBindingIntact, "CURRENT_ASSET", v));
        }
        EvidenceClass::SignerAssertion => {
            if rec.claim_type == "c2pa.ingredient_history_validation" {
                let v = match vs {
                    VerificationStatus::Valid => Vote::Supports,
                    VerificationStatus::Invalid => Vote::Opposes,
                    _ => Vote::Unavailable,
                };
                out.push((
                    Predicate::HistoricalLineageIntact,
                    "HISTORICAL_INGREDIENT",
                    v,
                ));
            }
            if let Some(dst) = rec
                .attributes
                .get("digital_source_type")
                .and_then(|v| v.as_str())
            {
                if matches!(dst, "digitalCapture" | "human_capture") {
                    let v = match vs {
                        VerificationStatus::Valid => Vote::Supports,
                        VerificationStatus::Invalid => Vote::Opposes,
                        _ => Vote::Unavailable,
                    };
                    out.push((Predicate::DeclaredOriginHumanCapture, "CREATION_TIME", v));
                } else if matches!(
                    dst,
                    "trainedAlgorithmicMedia"
                        | "digitalCreation"
                        | "algorithmicMedia"
                        | "synthetic"
                ) {
                    let v = if vs == VerificationStatus::Valid {
                        Vote::Supports
                    } else {
                        Vote::Unavailable
                    };
                    out.push((Predicate::DeclaredOriginSynthetic, "CREATION_TIME", v));
                }
            }
        }
        EvidenceClass::TrustPolicyObservation => {
            let ts = rec.trust_status;
            let v = if matches!(
                ts,
                TrustStatus::TrustedVerified | TrustStatus::TrustedOfflineUnchecked
            ) && vs != VerificationStatus::Invalid
            {
                Vote::Supports
            } else if matches!(
                ts,
                TrustStatus::Revoked
                    | TrustStatus::Expired
                    | TrustStatus::Untrusted
                    | TrustStatus::SelfAsserted
                    | TrustStatus::Unknown
            ) || vs == VerificationStatus::Invalid
            {
                Vote::Opposes
            } else {
                Vote::Unavailable
            };
            out.push((Predicate::SignerCredentialTrusted, "OFFLINE_POLICY_TIME", v));
        }
        EvidenceClass::SpatialIntegrityProof => {
            let v = match vs {
                VerificationStatus::Valid => Vote::Supports,
                VerificationStatus::Invalid => Vote::Opposes,
                _ => Vote::Unavailable,
            };
            out.push((Predicate::SpatialReferenceMatch, "CURRENT_ASSET", v));
        }
        EvidenceClass::WatermarkOutput => {
            let (cal_ok, fpr_ok) = if let Some(c) = &rec.calibration {
                (
                    c.calibrated,
                    c.empirical_fpr
                        .is_none_or(|f| f <= policy.watermark_max_fpr),
                )
            } else {
                (true, true)
            };
            let v = if vs == VerificationStatus::Valid && cal_ok && fpr_ok {
                if rec
                    .attributes
                    .get("watermark_kind")
                    .and_then(|v| v.as_str())
                    == Some("ai_generated")
                {
                    out.push((
                        Predicate::DeclaredOriginHumanCapture,
                        "CREATION_TIME",
                        Vote::Opposes,
                    ));
                }
                Vote::Supports
            } else if vs == VerificationStatus::Indeterminate
                || (vs == VerificationStatus::Valid && !cal_ok)
            {
                Vote::Abstained
            } else if vs == VerificationStatus::Invalid {
                Vote::Opposes
            } else {
                Vote::Unavailable
            };
            out.push((Predicate::WatermarkLocatorRecovered, "CURRENT_ASSET", v));

            let wstate = rec
                .attributes
                .get("watermark_state")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    rec.attributes
                        .get("registry_resolution_status")
                        .and_then(|v| v.as_str())
                });
            if let Some(st) = wstate {
                let wv = match st {
                    "RECOVERED_PROVENANCE_VALIDATED" => Vote::Supports,
                    "CURRENT_ASSET_BINDING_MISMATCH"
                    | "REGISTRY_INTEGRITY_FAILED"
                    | "WATERMARK_PROVENANCE_CONFLICT" => Vote::Opposes,
                    "IDENTIFIER_AMBIGUOUS" => Vote::Abstained,
                    _ => Vote::Unavailable,
                };
                out.push((Predicate::WatermarkRegistryBound, "CURRENT_ASSET", wv));
            }
        }
        EvidenceClass::PassiveForensicPrediction => {
            let pv = if vs == VerificationStatus::Indeterminate
                || rec.calibration.as_ref().is_some_and(|c| !c.calibrated)
            {
                Vote::Abstained
            } else if matches!(
                vs,
                VerificationStatus::Unsupported
                    | VerificationStatus::Unavailable
                    | VerificationStatus::Failed
            ) {
                Vote::Unavailable
            } else if vs == VerificationStatus::Invalid {
                Vote::Supports
            } else if vs == VerificationStatus::Valid {
                let loc_anom = rec
                    .attributes
                    .get("localization_status")
                    .and_then(|v| v.as_str())
                    == Some("PASSIVE_ANOMALY_OBSERVED");
                let score = rec.calibration.as_ref().and_then(|c| c.score);
                let thresh = rec
                    .calibration
                    .as_ref()
                    .and_then(|c| c.threshold_applied)
                    .unwrap_or(policy.passive_suspicion_threshold);
                if loc_anom || score.is_some_and(|s| s >= thresh) {
                    Vote::Supports
                } else {
                    Vote::Opposes
                }
            } else {
                Vote::Unavailable
            };
            out.push((Predicate::PassiveVisualAnomaly, "CURRENT_ASSET", pv));
        }
        EvidenceClass::OperationalState => {
            let ov = match vs {
                VerificationStatus::Valid => Vote::Supports,
                VerificationStatus::Failed | VerificationStatus::Unsupported => Vote::Opposes,
                VerificationStatus::Indeterminate => Vote::Abstained,
                _ => Vote::Unavailable,
            };
            out.push((Predicate::OperationalPipelineHealthy, "CURRENT_ASSET", ov));
        }
    }
    out
}

pub fn reconcile_v2(
    records: &[EvidenceRecord],
    policy: &PolicyConfig,
) -> Result<FusionReportV2, CryptolensError> {
    let v1 = reconcile(records, policy)?;
    let mut ordered = records.to_vec();
    ordered.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));
    let dg = analyze_evidence_dependencies(&ordered)?;
    let asset_id = v1.asset_id.clone();

    type BucketKey = (String, String, String);
    type BucketItems<'a> = Vec<(&'a EvidenceRecord, Vote, Option<String>)>;
    let mut buckets: BTreeMap<BucketKey, BucketItems<'_>> = BTreeMap::new();

    for rec in &ordered {
        let ref_val = rec
            .attributes
            .get("reference_asset_sha256")
            .or_else(|| rec.attributes.get("reference_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string());
        let sscope = scope_str(rec).to_string();
        for (pred, tscope, vote) in votes_for_record(rec, policy) {
            buckets
                .entry((
                    pred.as_str().to_string(),
                    tscope.to_string(),
                    sscope.clone(),
                ))
                .or_default()
                .push((rec, vote, ref_val.clone()));
        }
    }

    buckets
        .entry((
            Predicate::CurrentHardBindingIntact.as_str().to_string(),
            "CURRENT_ASSET".to_string(),
            "WHOLE_ASSET".to_string(),
        ))
        .or_default();

    let mut claim_states = Vec::with_capacity(buckets.len());
    for (idx, ((pred, tscope, sscope), items)) in buckets.into_iter().enumerate() {
        let mut sup_groups = BTreeSet::new();
        let mut opp_groups = BTreeSet::new();
        let mut raw_sup = 0usize;
        let mut raw_opp = 0usize;
        let mut unavail = 0usize;
        let mut abstained = 0usize;
        let mut eids = Vec::new();
        let mut groups_used = BTreeSet::new();
        let mut tiers = BTreeSet::new();
        let mut lims: Vec<String> = Vec::new();
        let mut refs = BTreeSet::new();

        for (rec, vote, ref_val) in items {
            eids.push(rec.evidence_id.clone());
            tiers.insert(tier_str(rec.evidence_class).to_string());
            if let Some(rv) = ref_val {
                refs.insert(rv);
            }
            let gid = dg
                .independence_group_by_id
                .get(&rec.evidence_id)
                .cloned()
                .unwrap_or_else(|| format!("singleton:{}", rec.evidence_id));
            groups_used.insert(gid.clone());
            for l in &rec.limitations {
                if !lims.contains(l) {
                    lims.push(l.clone());
                }
            }
            match vote {
                Vote::Supports => {
                    raw_sup += 1;
                    sup_groups.insert(gid);
                }
                Vote::Opposes => {
                    raw_opp += 1;
                    opp_groups.insert(gid);
                }
                Vote::Abstained => abstained += 1,
                Vote::Unavailable => unavail += 1,
            }
        }
        eids.sort();
        if lims.is_empty() {
            lims.push("No observations recorded for this proposition scope.".to_string());
        }
        let bstate = match (!sup_groups.is_empty(), !opp_groups.is_empty()) {
            (true, true) => BelnapState::BothSupportedAndOpposed,
            (true, false) => BelnapState::SupportedOnly,
            (false, true) => BelnapState::OpposedOnly,
            (false, false) => BelnapState::Neither,
        };
        let reference_id = if refs.is_empty() {
            None
        } else {
            let v: Vec<String> = refs.into_iter().collect();
            Some(v.join(","))
        };
        let epistemic_tier = if tiers.is_empty() {
            "NONE".to_string()
        } else {
            let v: Vec<String> = tiers.into_iter().collect();
            v.join("+")
        };

        claim_states.push(ClaimStateV2 {
            claim_id: format!("clm-{:03}-{}", idx + 1, pred.to_ascii_lowercase()),
            predicate: pred,
            subject_id: asset_id.clone(),
            asset_id: asset_id.clone(),
            reference_id,
            temporal_scope: tscope,
            spatial_scope: sscope,
            epistemic_tier,
            belnap_state: bstate,
            independent_support_count: sup_groups.len(),
            independent_oppose_count: opp_groups.len(),
            raw_support_count: raw_sup,
            raw_oppose_count: raw_opp,
            unavailable_count: unavail,
            abstained_count: abstained,
            source_evidence_ids: eids,
            independence_groups: groups_used.into_iter().collect(),
            limitations: lims,
        });
    }

    let mut discrepancies = Vec::new();
    for cf in &v1.conflicts {
        let (dclass, is_contra) = classify_conflict_code(&cf.conflict_code);
        discrepancies.push(DiscrepancyRecordV2 {
            rule_code: cf.conflict_code.clone(),
            discrepancy_class: dclass.to_string(),
            severity: cf.severity.clone(),
            is_logical_contradiction: is_contra,
            involved_evidence_ids: cf.evidence_ids.clone(),
            explanation: cf.explanation.clone(),
        });
    }

    if dg.cycle_detected
        || !dg.missing_dependency_ids.is_empty()
        || !dg.invalid_dependency_ids.is_empty()
    {
        discrepancies.push(DiscrepancyRecordV2 {
            rule_code: "OP-01_CYCLIC_OR_MISSING_DEPENDENCY".to_string(),
            discrepancy_class: "OPERATIONAL_INCONSISTENCY".to_string(),
            severity: "HIGH".to_string(),
            is_logical_contradiction: false,
            involved_evidence_ids: ordered.iter().map(|r| r.evidence_id.clone()).collect(),
            explanation: format!(
                "Dependency graph anomaly detected (cycle={}, missing={:?}, invalid={:?}).",
                dg.cycle_detected, dg.missing_dependency_ids, dg.invalid_dependency_ids
            ),
        });
    }

    let axes = &v1.axes;
    if axes.provenance_status == "VERIFIED_BINDING"
        && matches!(
            axes.signer_trust.as_str(),
            "UNTRUSTED_SIGNER" | "REVOKED_SIGNER" | "EXPIRED_WITHOUT_TSA"
        )
    {
        discrepancies.push(DiscrepancyRecordV2 {
            rule_code: "TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH".to_string(),
            discrepancy_class: "TRUST_POLICY_VIOLATION".to_string(),
            severity: "HIGH".to_string(),
            is_logical_contradiction: false,
            involved_evidence_ids: ordered
                .iter()
                .filter(|r| {
                    matches!(
                        r.evidence_class,
                        EvidenceClass::CryptographicFact | EvidenceClass::TrustPolicyObservation
                    )
                })
                .map(|r| r.evidence_id.clone())
                .collect(),
            explanation: format!(
                "Signature mathematics succeeded while signer trust resolved to {}.",
                axes.signer_trust
            ),
        });
    }

    let mut violations = BTreeSet::new();
    if axes.content_integrity == "HARD_BINDING_BROKEN"
        || matches!(
            axes.provenance_status.as_str(),
            "INVALID_BINDING" | "MALFORMED_MANIFEST"
        )
    {
        violations.insert("HARD_BINDING_BROKEN".to_string());
    }
    if axes.signer_trust == "REVOKED_SIGNER" {
        violations.insert("REVOKED_SIGNER".to_string());
    }
    if matches!(
        axes.spatial_proof.as_str(),
        "SPATIAL_VIOLATION_LOCALIZED" | "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
    ) {
        violations.insert(axes.spatial_proof.clone());
    }
    for d in &discrepancies {
        if d.is_logical_contradiction {
            violations.insert(d.rule_code.clone());
        }
    }

    let mut abst_reasons = BTreeSet::new();
    if dg.cycle_detected
        || !dg.missing_dependency_ids.is_empty()
        || !dg.invalid_dependency_ids.is_empty()
    {
        abst_reasons.insert("DEPENDENCY_GRAPH_ANOMALY".to_string());
    }
    let passive_abstained = axes.forensic_suspicion == "DEGRADED_OR_OOD_ABSTAINED"
        || claim_states.iter().any(|c| {
            c.predicate == Predicate::PassiveVisualAnomaly.as_str()
                && c.abstained_count > 0
                && c.independent_support_count == 0
                && c.independent_oppose_count == 0
        });
    if passive_abstained
        && matches!(
            axes.provenance_status.as_str(),
            "NO_PROVENANCE" | "UNAVAILABLE"
        )
        && axes.spatial_proof == "NOT_AVAILABLE"
    {
        abst_reasons.insert("PASSIVE_ABSTAINED_OR_UNRELIABLE".to_string());
    }
    if matches!(
        axes.provenance_status.as_str(),
        "NO_PROVENANCE" | "UNAVAILABLE" | "UNSUPPORTED"
    ) && matches!(
        axes.spatial_proof.as_str(),
        "NOT_AVAILABLE" | "PROOF_MISSING_OR_MALFORMED"
    ) && axes.watermark_evidence == "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
        && matches!(
            axes.forensic_suspicion.as_str(),
            "NOT_RUN" | "DEGRADED_OR_OOD_ABSTAINED"
        )
        && abst_reasons.is_empty()
    {
        abst_reasons.insert("INSUFFICIENT_INDEPENDENT_EVIDENCE".to_string());
    }
    let has_ambig_wm = ordered.iter().any(|r| {
        r.evidence_class == EvidenceClass::WatermarkOutput
            && r.attributes.get("watermark_state").and_then(|v| v.as_str())
                == Some("IDENTIFIER_AMBIGUOUS")
    });
    if has_ambig_wm
        && axes.provenance_status == "NO_PROVENANCE"
        && axes.spatial_proof == "NOT_AVAILABLE"
    {
        abst_reasons.insert("UNRESOLVED_AMBIGUOUS_WATERMARK_IDENTIFIER".to_string());
    }

    let (decision, abst_triggered) = if !violations.is_empty() {
        let dec = if v1.summary_labels.iter().any(|l| l == "INVALID_PROVENANCE")
            || violations.contains("HARD_BINDING_BROKEN")
            || violations.contains("REVOKED_SIGNER")
        {
            "INVALID_PROVENANCE"
        } else if discrepancies.iter().any(|d| d.is_logical_contradiction) {
            "CONFLICTING_EVIDENCE"
        } else if matches!(
            axes.spatial_proof.as_str(),
            "SPATIAL_VIOLATION_LOCALIZED" | "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
        ) {
            "SPATIAL_INTEGRITY_VIOLATION"
        } else {
            "CONFLICTING_EVIDENCE"
        };
        (dec.to_string(), false)
    } else if matches!(
        axes.signer_trust.as_str(),
        "UNTRUSTED_SIGNER" | "EXPIRED_WITHOUT_TSA"
    ) || v1.summary_labels.iter().any(|l| l == "UNTRUSTED_SIGNER")
    {
        ("UNTRUSTED_SIGNER".to_string(), false)
    } else if !abst_reasons.is_empty() || v1.abstention.abstained {
        if v1.abstention.abstained && abst_reasons.is_empty() {
            abst_reasons.insert("UPSTREAM_POLICY_ABSTENTION".to_string());
        }
        ("ABSTAIN".to_string(), true)
    } else if axes.provenance_status == "VERIFIED_BINDING"
        && matches!(
            axes.signer_trust.as_str(),
            "TRUSTED_REVOCATION_CHECKED" | "TRUSTED_OFFLINE_UNCHECKED"
        )
    {
        ("VERIFIED_PROVENANCE".to_string(), false)
    } else if discrepancies.iter().any(|d| {
        matches!(
            d.discrepancy_class.as_str(),
            "FORMAL_CONTRADICTION" | "CROSS_SIGNAL_DISCREPANCY"
        )
    }) {
        ("CONFLICTING_EVIDENCE".to_string(), false)
    } else if axes.forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED" {
        ("MANIPULATION_SUSPECTED".to_string(), false)
    } else {
        ("LOW_ANOMALY_NO_PROVENANCE".to_string(), false)
    };

    Ok(FusionReportV2 {
        schema_version: "cryptolens.fusion_report.v2".to_string(),
        policy_version: policy.policy_version.clone(),
        asset_id,
        dependency_graph: dg,
        claim_states,
        discrepancies,
        selective_decision: SelectiveDecisionV2 {
            decision,
            coverage_eligible: !abst_triggered,
            abstention_triggered: abst_triggered,
            abstention_reasons: abst_reasons.into_iter().collect(),
            established_integrity_violations_preserved: violations.into_iter().collect(),
        },
        v1_compatibility_report: v1,
    })
}
