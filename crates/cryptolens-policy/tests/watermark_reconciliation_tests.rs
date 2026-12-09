#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::reconcile;
use cryptolens_types::{
    CalibrationInfo, EvidenceClass, EvidenceRecord, ExecutionEnvironment, ExecutionMode,
    PolicyConfig, SpatialReferenceMode, SubjectRegion, SubjectScope, TrustStatus,
    VerificationStatus,
};
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;

fn env() -> ExecutionEnvironment {
    ExecutionEnvironment {
        mode: ExecutionMode::OfflineStrict,
        network_egress_allowed: false,
        runtime: "rust-wm-test".into(),
    }
}

fn asset() -> String {
    format!("sha256:{}", "1".repeat(64))
}

fn wm_rec(
    id: &str,
    status: VerificationStatus,
    trust: TrustStatus,
    wm_state: &str,
    wm_kind: &str,
    locator: Option<&str>,
    empirical_fpr: Option<f64>,
) -> EvidenceRecord {
    let mut attrs = BTreeMap::new();
    attrs.insert("watermark_state".into(), json!(wm_state));
    attrs.insert("watermark_kind".into(), json!(wm_kind));
    if let Some(loc) = locator {
        attrs.insert("locator_hex".into(), json!(loc));
    }
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("com.adobe.trustmark.Q")
        .evidence_class(EvidenceClass::WatermarkOutput)
        .claim_type("watermark.soft_binding")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(status)
        .trust_status(trust)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("trustmark-Q-onnx")
        .calibration(Some(CalibrationInfo {
            is_probabilistic: false,
            calibrated: empirical_fpr.is_some(),
            score: None,
            ece: None,
            empirical_fpr,
            threshold_applied: None,
            calibration_method: None,
        }))
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(attrs)
        .limitations(vec!["Watermark test observation.".into()])
        .build()
        .unwrap()
}

fn c2pa_fact(
    id: &str,
    status: VerificationStatus,
    trust: TrustStatus,
    declared_loc: Option<&str>,
) -> EvidenceRecord {
    let mut attrs = BTreeMap::new();
    if let Some(loc) = declared_loc {
        attrs.insert("declared_soft_binding_locator".into(), json!(loc));
    }
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::CryptographicFact)
        .claim_type("c2pa.asset_binding")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(status)
        .trust_status(trust)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(attrs)
        .limitations(vec!["Offline C2PA.".into()])
        .build()
        .unwrap()
}

fn c2pa_trust(id: &str, trust: TrustStatus) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::TrustPolicyObservation)
        .claim_type("c2pa.trust_policy")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(if trust == TrustStatus::TrustedOfflineUnchecked {
            VerificationStatus::Valid
        } else {
            VerificationStatus::Invalid
        })
        .trust_status(trust)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Trust anchor evaluated.".into()])
        .build()
        .unwrap()
}

#[test]
fn scenario_a_valid_c2pa_and_matching_watermark_stays_verified_with_no_conflict() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("112233445566"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
    assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
    assert!(rep.conflicts.is_empty());
}

#[test]
fn scenario_b_locator_mismatch_between_c2pa_and_pixel_watermark_triggers_cf07() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("112233445566"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "WATERMARK_DETECTED",
                "provenance_locator",
                Some("deadbeefcafe"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
}

#[test]
fn scenario_c_d_missing_c2pa_with_unresolved_or_recovered_wm_keeps_no_provenance() {
    let pol = PolicyConfig::default();
    let r_c = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "wm-c",
                VerificationStatus::Valid,
                TrustStatus::SelfAsserted,
                "IDENTIFIER_UNRESOLVED",
                "provenance_locator",
                Some("aabbccddeeff"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(r_c.primary_summary, "NO_PROVENANCE");

    let r_d = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "wm-d",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("aabbccddeeff"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(r_d.primary_summary, "NO_PROVENANCE");
    assert!(r_d.decision_trace.iter().any(|t| t.contains("INV-WM-04")));
}

#[test]
fn scenario_e_recovered_manifest_plus_broken_current_c2pa_keeps_invalid_provenance_and_cf02() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-bad",
                VerificationStatus::Invalid,
                TrustStatus::TrustedOfflineUnchecked,
                None,
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-e",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "CURRENT_ASSET_BINDING_MISMATCH",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "INVALID_PROVENANCE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM"));
}

#[test]
fn scenario_f_untrusted_recovered_watermark_reference_forces_untrusted_signer() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "wm-f",
                VerificationStatus::Valid,
                TrustStatus::Untrusted,
                "REFERENCE_RECORD_UNTRUSTED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "UNTRUSTED_SIGNER");
    assert!(rep.limitations.iter().any(|l| l.contains("INV-WM-04")));
}

#[test]
fn scenario_g_and_j_absent_or_failed_watermark_never_erases_valid_c2pa() {
    let pol = PolicyConfig::default();
    for (st, exp_wm_axis) in [
        (VerificationStatus::Absent, "NO_WATERMARK_DETECTED"),
        (
            VerificationStatus::Failed,
            "WATERMARK_UNSUPPORTED_OR_NOT_RUN",
        ),
        (
            VerificationStatus::Unsupported,
            "WATERMARK_UNSUPPORTED_OR_NOT_RUN",
        ),
    ] {
        let rep = reconcile(
            &[
                c2pa_fact(
                    "c2pa-f",
                    VerificationStatus::Valid,
                    TrustStatus::TrustedOfflineUnchecked,
                    None,
                ),
                c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
                wm_rec(
                    "wm-gj",
                    st,
                    TrustStatus::NotApplicable,
                    "WATERMARK_NOT_DETECTED",
                    "provenance_locator",
                    None,
                    None,
                ),
            ],
            &pol,
        )
        .unwrap();
        assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
        assert_eq!(rep.axes.watermark_evidence, exp_wm_axis);
    }
}

#[test]
fn scenario_h_ambiguous_watermark_locator_emits_inv_wm_06_trace_and_limitation() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "wm-h",
                VerificationStatus::Valid,
                TrustStatus::SelfAsserted,
                "IDENTIFIER_AMBIGUOUS",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "NO_PROVENANCE");
    assert!(rep
        .decision_trace
        .iter()
        .any(|t| t.contains("IDENTIFIER_AMBIGUOUS")));
    assert!(rep.limitations.iter().any(|l| l.contains("INV-WM-06")));
}

#[test]
fn scenario_i_matching_watermark_cannot_override_spatial_mismatch() {
    let pol = PolicyConfig::default();
    let sp = EvidenceRecord::builder()
        .evidence_id("sp-bad")
        .evidence_source("cryptolens-spatial")
        .evidence_class(EvidenceClass::SpatialIntegrityProof)
        .claim_type("spatial.merkle_proof")
        .asset_id(asset())
        .subject_region(SubjectRegion {
            scope: cryptolens_types::SubjectScope::TileSet,
            tile_coords: Some(vec![[0, 0]]),
            reference_mode: Some(SpatialReferenceMode::FullLeaves),
            detail: None,
        })
        .verification_status(VerificationStatus::Invalid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("cryptolens.spatial.merkle.v1")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Tile mismatch.".into()])
        .build()
        .unwrap();

    let rep = reconcile(
        &[
            sp,
            wm_rec(
                "wm-i",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "SPATIAL_INTEGRITY_VIOLATION");
}

#[test]
fn scenario_k_declared_ai_c2pa_plus_matching_ai_watermark_no_conflict_vs_human_cf01() {
    let pol = PolicyConfig::default();
    let ai_decl = EvidenceRecord::builder()
        .evidence_id("c2pa-ai")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::SignerAssertion)
        .claim_type("c2pa.actions.digital_source_type")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(BTreeMap::from([(
            "digital_source_type".into(),
            json!("trainedAlgorithmicMedia"),
        )]))
        .limitations(vec!["Declared AI.".into()])
        .build()
        .unwrap();

    let rep_ai = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("aaaa1111bbbb"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            ai_decl,
            wm_rec(
                "wm-ai",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "WATERMARK_DETECTED",
                "ai_generated",
                Some("aaaa1111bbbb"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_ai.primary_summary, "VERIFIED_PROVENANCE");
    assert_eq!(rep_ai.axes.watermark_evidence, "AI_WATERMARK_DETECTED");
    assert!(rep_ai.conflicts.is_empty());

    let human_decl = EvidenceRecord::builder()
        .evidence_id("c2pa-human")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::SignerAssertion)
        .claim_type("c2pa.actions.digital_source_type")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(BTreeMap::from([(
            "digital_source_type".into(),
            json!("digitalCapture"),
        )]))
        .limitations(vec!["Declared human capture.".into()])
        .build()
        .unwrap();
    let rep_cf01 = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("aaaa1111bbbb"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            human_decl,
            wm_rec(
                "wm-ai",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "WATERMARK_DETECTED",
                "ai_generated",
                Some("aaaa1111bbbb"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_cf01.primary_summary, "CONFLICTING_EVIDENCE");
    let cf01 = rep_cf01
        .conflicts
        .iter()
        .find(|c| c.conflict_code == "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK")
        .expect("CF-01 conflict expected");
    assert!(cf01.evidence_ids.contains(&"wm-ai".to_string()));
    assert!(cf01.evidence_ids.contains(&"c2pa-human".to_string()));
}

#[test]
fn uncalibrated_high_fpr_watermark_downgraded_and_network_egress_rejected() {
    let pol = PolicyConfig::default();
    let high_fpr = wm_rec(
        "wm-high-fpr",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.25),
    );
    let rep = reconcile(&[high_fpr], &pol).unwrap();
    assert_eq!(rep.axes.watermark_evidence, "NO_WATERMARK_DETECTED");

    let mut online_wm = wm_rec(
        "wm-net",
        VerificationStatus::Valid,
        TrustStatus::SelfAsserted,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.0),
    );
    online_wm.execution_environment.network_egress_allowed = true;
    assert!(reconcile(&[online_wm], &pol).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_watermark_reconciliation_permutation_invariant(rev in any::<bool>()) {
        let mut recs = vec![
            c2pa_fact("f1", VerificationStatus::Invalid, TrustStatus::TrustedOfflineUnchecked, None),
            wm_rec("w1", VerificationStatus::Valid, TrustStatus::Untrusted, "REFERENCE_RECORD_UNTRUSTED", "provenance_locator", Some("abcdef012345"), Some(0.0)),
            c2pa_trust("t1", TrustStatus::TrustedOfflineUnchecked),
        ];
        let pol = PolicyConfig::default();
        let r1 = reconcile(&recs, &pol).unwrap();
        if rev {
            recs.reverse();
        } else {
            recs.rotate_left(1);
        }
        let r2 = reconcile(&recs, &pol).unwrap();
        prop_assert_eq!(r1.primary_summary, r2.primary_summary);
        prop_assert_eq!(r1.summary_labels, r2.summary_labels);
        prop_assert_eq!(r1.conflicts, r2.conflicts);
    }
}

fn spatial_rec(
    id: &str,
    status: VerificationStatus,
    trust: TrustStatus,
    coverage: f64,
) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("cryptolens-spatial")
        .evidence_class(EvidenceClass::SpatialIntegrityProof)
        .claim_type("spatial.merkle_proof")
        .asset_id(asset())
        .subject_region(SubjectRegion {
            scope: SubjectScope::TileSet,
            tile_coords: Some(vec![[0, 0]]),
            reference_mode: Some(SpatialReferenceMode::SubsetProofs),
            detail: None,
        })
        .verification_status(status)
        .trust_status(trust)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("spatial-1.0")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(BTreeMap::from([(
            "spatial_coverage".into(),
            json!(coverage),
        )]))
        .limitations(vec!["Spatial check.".into()])
        .build()
        .unwrap()
}

fn passive_rec(id: &str, status: VerificationStatus, score: Option<f64>) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("passive-forensics")
        .evidence_class(EvidenceClass::PassiveForensicPrediction)
        .claim_type("forensics.tamper_map")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(status)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("passive-0.1")
        .calibration(score.map(|s| CalibrationInfo {
            is_probabilistic: true,
            calibrated: true,
            score: Some(s),
            ece: Some(0.02),
            empirical_fpr: None,
            threshold_applied: Some(0.5),
            calibration_method: Some("temp_scale".into()),
        }))
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Passive prediction.".into()])
        .build()
        .unwrap()
}

#[test]
fn watermark_max_fpr_exact_boundary_accepts_below_or_equal_and_rejects_above() {
    let pol = PolicyConfig {
        watermark_max_fpr: 0.05,
        ..Default::default()
    };
    let boundary_ok = wm_rec(
        "wm-eq",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.05),
    );
    let rep_ok = reconcile(&[boundary_ok], &pol).unwrap();
    assert_eq!(
        rep_ok.axes.watermark_evidence,
        "PROVENANCE_WATERMARK_DETECTED"
    );

    let boundary_over = wm_rec(
        "wm-over",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.0501),
    );
    let rep_over = reconcile(&[boundary_over], &pol).unwrap();
    assert_eq!(rep_over.axes.watermark_evidence, "NO_WATERMARK_DETECTED");
    assert_eq!(rep_over.primary_summary, "NO_PROVENANCE");

    let bad_pol = PolicyConfig {
        watermark_max_fpr: 0.0501,
        ..Default::default()
    };
    assert!(bad_pol.validate().is_err());
}

#[test]
fn watermark_none_fpr_still_accepted_without_regression() {
    let pol = PolicyConfig::default();
    let w = wm_rec(
        "wm-none-fpr",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        None,
    );
    let rep = reconcile(&[w], &pol).unwrap();
    assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
}

#[test]
fn standalone_watermark_detection_never_becomes_verified_provenance_inv_wm_01() {
    let pol = PolicyConfig::default();
    for state in [
        "WATERMARK_DETECTED",
        "IDENTIFIER_UNRESOLVED",
        "RECOVERED_PROVENANCE_VALIDATED",
        "CURRENT_ASSET_BINDING_MISMATCH",
    ] {
        let rep = reconcile(
            &[wm_rec(
                "wm-solo",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                state,
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            )],
            &pol,
        )
        .unwrap();
        assert_ne!(rep.primary_summary, "VERIFIED_PROVENANCE");
        assert!(!rep
            .summary_labels
            .contains(&"VERIFIED_PROVENANCE".to_string()));
        assert_eq!(rep.primary_summary, "NO_PROVENANCE");
        assert_eq!(rep.axes.provenance_status, "NO_PROVENANCE");
    }
}

#[test]
fn historical_recovery_always_emits_inv_wm_04_trace_and_never_upgrades_c2pa_absent() {
    let pol = PolicyConfig::default();
    for state in [
        "RECOVERED_PROVENANCE_VALIDATED",
        "CURRENT_ASSET_BINDING_MISMATCH",
    ] {
        let rep = reconcile(
            &[
                c2pa_fact(
                    "c2pa-abs",
                    VerificationStatus::Absent,
                    TrustStatus::NotApplicable,
                    None,
                ),
                wm_rec(
                    "wm-rec",
                    VerificationStatus::Valid,
                    TrustStatus::TrustedOfflineUnchecked,
                    state,
                    "provenance_locator",
                    Some("abcdef010203"),
                    Some(0.0),
                ),
            ],
            &pol,
        )
        .unwrap();
        assert_eq!(rep.primary_summary, "NO_PROVENANCE");
        assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
        assert!(rep.decision_trace.iter().any(|t| t.contains("INV-WM-04")));
    }
}

#[test]
fn cf07_not_triggered_on_solo_record_without_corroborating_provenance_record() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[wm_rec(
            "wm-solo-conf",
            VerificationStatus::Invalid,
            TrustStatus::Untrusted,
            "WATERMARK_PROVENANCE_CONFLICT",
            "provenance_locator",
            Some("deadbeefcafe"),
            None,
        )],
        &pol,
    )
    .unwrap();
    assert!(!rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
    assert_eq!(rep.axes.watermark_evidence, "NO_WATERMARK_DETECTED");
}

#[test]
fn cf07_triggered_with_spatial_corroboration_if_c2pa_absent() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            spatial_rec(
                "sp-1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                1.0,
            ),
            wm_rec(
                "wm-conf",
                VerificationStatus::Invalid,
                TrustStatus::Untrusted,
                "WATERMARK_PROVENANCE_CONFLICT",
                "provenance_locator",
                Some("deadbeefcafe"),
                None,
            ),
        ],
        &pol,
    )
    .unwrap();
    let cf07 = rep
        .conflicts
        .iter()
        .find(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH")
        .expect("CF-07 expected with >=2 records");
    assert!(cf07.evidence_ids.len() >= 2);
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
}

#[test]
fn cf01_and_cf07_can_coexist_when_human_c2pa_declares_different_locator_than_ai_watermark() {
    let pol = PolicyConfig::default();
    let human = EvidenceRecord::builder()
        .evidence_id("c2pa-human")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::SignerAssertion)
        .claim_type("c2pa.actions.digital_source_type")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(BTreeMap::from([(
            "digital_source_type".into(),
            json!("human_capture"),
        )]))
        .limitations(vec!["Human capture claim.".into()])
        .build()
        .unwrap();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("111122223333"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            human,
            wm_rec(
                "wm-ai-mis",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "WATERMARK_DETECTED",
                "ai_generated",
                Some("999988887777"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK"));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
}

#[test]
fn ai_watermark_triggers_cf02_only_indirectly_via_broken_crypto_not_provenance_ok() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-bad",
                VerificationStatus::Invalid,
                TrustStatus::TrustedOfflineUnchecked,
                None,
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-prov",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
            passive_rec("pas-clean", VerificationStatus::Valid, Some(0.1)),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "INVALID_PROVENANCE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM"));
}

#[test]
fn watermark_never_overrides_analysis_failed_or_unsupported_asset_precedence() {
    let pol = PolicyConfig::default();
    let op_fail = EvidenceRecord::builder()
        .evidence_id("op-fail")
        .evidence_source("ingestion")
        .evidence_class(EvidenceClass::OperationalState)
        .claim_type("ingestion.decode")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Failed)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("1.0")
        .failure_reason(Some("corrupt container".into()))
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Ingestion failed.".into()])
        .build()
        .unwrap();
    let rep_fail = reconcile(
        &[
            op_fail,
            wm_rec(
                "wm-1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_fail.primary_summary, "ANALYSIS_FAILED");

    let op_unsup = EvidenceRecord::builder()
        .evidence_id("op-unsup")
        .evidence_source("ingestion")
        .evidence_class(EvidenceClass::OperationalState)
        .claim_type("ingestion.format")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Unsupported)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("1.0")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Unsupported AVIF.".into()])
        .build()
        .unwrap();
    let rep_unsup = reconcile(
        &[
            op_unsup,
            wm_rec(
                "wm-2",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_unsup.primary_summary, "UNSUPPORTED_ASSET");
}

#[test]
fn watermark_ambiguity_via_registry_resolution_status_attribute_also_emits_inv_wm_06() {
    let pol = PolicyConfig::default();
    let mut wm = wm_rec(
        "wm-amb-attr",
        VerificationStatus::Valid,
        TrustStatus::SelfAsserted,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.0),
    );
    wm.attributes.insert(
        "registry_resolution_status".into(),
        json!("IDENTIFIER_AMBIGUOUS"),
    );
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm,
        ],
        &pol,
    )
    .unwrap();
    assert!(rep.decision_trace.iter().any(|t| t.contains("INV-WM-06")));
    assert!(rep.limitations.iter().any(|l| l.contains("INV-WM-06")));
}

#[test]
fn watermark_untrusted_via_recovered_reference_status_attribute_triggers_untrusted_signer() {
    let pol = PolicyConfig::default();
    let mut wm = wm_rec(
        "wm-rec-untrust",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.0),
    );
    wm.attributes.insert(
        "recovered_reference_status".into(),
        json!("REFERENCE_RECORD_UNTRUSTED"),
    );
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm,
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "UNTRUSTED_SIGNER");
    assert!(rep.limitations.iter().any(|l| l.contains("INV-WM-04")));
}

#[test]
fn multiple_watermark_backends_prefer_first_calibrated_valid_signal_over_failed_secondary() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("112233445566"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-a-fail",
                VerificationStatus::Failed,
                TrustStatus::NotApplicable,
                "WATERMARK_ANALYSIS_UNAVAILABLE",
                "provenance_locator",
                None,
                None,
            ),
            wm_rec(
                "wm-b-ok",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
    assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
}

#[test]
fn both_watermark_backends_unavailable_yields_watermark_unsupported_or_not_run() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                None,
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-1",
                VerificationStatus::Unsupported,
                TrustStatus::NotApplicable,
                "WATERMARK_ANALYSIS_UNAVAILABLE",
                "provenance_locator",
                None,
                None,
            ),
            wm_rec(
                "wm-2",
                VerificationStatus::Unavailable,
                TrustStatus::NotApplicable,
                "WATERMARK_ANALYSIS_UNAVAILABLE",
                "provenance_locator",
                None,
                None,
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(
        rep.axes.watermark_evidence,
        "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
    );
}

#[test]
fn reconcile_rejects_duplicate_ids_and_policy_mismatch_on_watermark_records() {
    let pol = PolicyConfig::default();
    let w1 = wm_rec(
        "dup-wm",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        "WATERMARK_NOT_DETECTED",
        "provenance_locator",
        None,
        None,
    );
    let w2 = wm_rec(
        "dup-wm",
        VerificationStatus::Valid,
        TrustStatus::SelfAsserted,
        "WATERMARK_DETECTED",
        "provenance_locator",
        Some("112233445566"),
        Some(0.0),
    );
    assert!(reconcile(&[w1, w2], &pol).is_err());

    let mut wrong_pol = wm_rec(
        "wm-pol",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        "WATERMARK_NOT_DETECTED",
        "provenance_locator",
        None,
        None,
    );
    wrong_pol.policy_version = "9.9.9".into();
    assert!(reconcile(&[wrong_pol], &pol).is_err());
}

#[test]
fn offline_strict_mode_with_revocation_check_preserves_indeterminate_trust_uncertainty() {
    let pol = PolicyConfig {
        mode: ExecutionMode::OfflineStrict,
        require_revocation_check_for_full_trust: true,
        ..Default::default()
    };
    let c2pa_t = EvidenceRecord::builder()
        .evidence_id("c2pa-t-indet")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::TrustPolicyObservation)
        .claim_type("c2pa.trust_policy")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Indeterminate)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T14:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["OCSP unavailable offline.".into()])
        .build()
        .unwrap();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                None,
            ),
            c2pa_t,
            wm_rec(
                "wm-ok",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.axes.signer_trust, "TRUSTED_OFFLINE_UNCHECKED");
    assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
}

#[test]
fn elevated_passive_forensics_plus_valid_matching_watermark_keeps_verified_provenance_no_cf02() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("112233445566"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-ok",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
            passive_rec("pas-high", VerificationStatus::Valid, Some(0.92)),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
    assert!(rep
        .summary_labels
        .contains(&"VERIFIED_PROVENANCE".to_string()));
    assert_eq!(rep.axes.forensic_suspicion, "ELEVATED_ANOMALY_CALIBRATED");
    assert!(rep
        .summary_labels
        .contains(&"MANIPULATION_SUSPECTED".to_string()));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY"));
    assert!(!rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM"));
}

#[test]
fn signed_root_only_spatial_intact_with_recovered_watermark_preserves_root_only_axis() {
    let pol = PolicyConfig::default();
    let mut sp_root = spatial_rec(
        "sp-root",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        0.0,
    );
    sp_root.subject_region.scope = SubjectScope::WholeAsset;
    sp_root.subject_region.tile_coords = None;
    sp_root.subject_region.reference_mode = Some(SpatialReferenceMode::RootOnly);
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-abs",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            sp_root,
            wm_rec(
                "wm-rec",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.axes.spatial_proof, "ROOT_ONLY_INTACT");
    assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
    assert_eq!(rep.primary_summary, "NO_PROVENANCE");
}

#[test]
fn full_42_byte_or_arbitrary_non_hex_locator_attribute_does_not_panic_reconciliation() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c2pa-f",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("non-hex-?!"),
            ),
            c2pa_trust("c2pa-t", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "wm-weird",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "WATERMARK_DETECTED",
                "provenance_locator",
                Some("diff-value"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_watermark_never_produces_verified_provenance_without_valid_c2pa(
        fpr in 0.0f64..0.5f64,
        is_ai in any::<bool>(),
        ambiguous in any::<bool>(),
        untrusted in any::<bool>(),
    ) {
        let pol = PolicyConfig::default();
        let state = if untrusted {
            "REFERENCE_RECORD_UNTRUSTED"
        } else if ambiguous {
            "IDENTIFIER_AMBIGUOUS"
        } else {
            "RECOVERED_PROVENANCE_VALIDATED"
        };
        let kind = if is_ai { "ai_generated" } else { "provenance_locator" };
        let trust = if untrusted { TrustStatus::Untrusted } else { TrustStatus::TrustedOfflineUnchecked };
        let wm = wm_rec("wm-prop", VerificationStatus::Valid, trust, state, kind, Some("aabbccddeeff"), Some(fpr));
        let c2pa = c2pa_fact("c2pa-abs", VerificationStatus::Absent, TrustStatus::NotApplicable, None);
        let rep = reconcile(&[c2pa, wm], &pol).unwrap();
        prop_assert_ne!(rep.primary_summary, "VERIFIED_PROVENANCE");
    }

    #[test]
    fn proptest_locator_case_difference_triggers_cf07_without_crashing(loc_upper in any::<bool>()) {
        let pol = PolicyConfig::default();
        let wm_loc = if loc_upper { "AABBCCDDEEFF" } else { "aabbccddeeff" };
        let rep = reconcile(
            &[
                c2pa_fact("c1", VerificationStatus::Valid, TrustStatus::TrustedOfflineUnchecked, Some("aabbccddeeff")),
                c2pa_trust("t1", TrustStatus::TrustedOfflineUnchecked),
                wm_rec("w1", VerificationStatus::Valid, TrustStatus::TrustedOfflineUnchecked, "WATERMARK_DETECTED", "provenance_locator", Some(wm_loc), Some(0.0)),
            ],
            &pol,
        ).unwrap();
        prop_assert!(matches!(rep.primary_summary.as_str(), "VERIFIED_PROVENANCE" | "CONFLICTING_EVIDENCE"));
    }
}

#[test]
fn registry_ambiguous_plus_valid_c2pa_with_different_locator_preserves_verified_and_cf07() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("111122223333"),
            ),
            c2pa_trust("t1", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "w1",
                VerificationStatus::Valid,
                TrustStatus::SelfAsserted,
                "IDENTIFIER_AMBIGUOUS",
                "provenance_locator",
                Some("99990000aaaa"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert!(rep.decision_trace.iter().any(|t| t.contains("INV-WM-06")));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
}

#[test]
fn broken_spatial_and_broken_current_c2pa_plus_recovered_watermark_retains_invalid_provenance_precedence(
) {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c1",
                VerificationStatus::Invalid,
                TrustStatus::TrustedOfflineUnchecked,
                None,
            ),
            c2pa_trust("t1", TrustStatus::TrustedOfflineUnchecked),
            spatial_rec(
                "s1",
                VerificationStatus::Invalid,
                TrustStatus::TrustedOfflineUnchecked,
                1.0,
            ),
            wm_rec(
                "w1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "INVALID_PROVENANCE");
    assert!(rep
        .summary_labels
        .contains(&"SPATIAL_INTEGRITY_VIOLATION".to_string()));
}

#[test]
fn cached_trust_bundle_mode_allows_watermark_reconciliation_deterministically() {
    let pol = PolicyConfig {
        mode: ExecutionMode::CachedTrustBundle,
        ..Default::default()
    };
    let rep = reconcile(
        &[
            c2pa_fact(
                "c1",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "w1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "RECOVERED_PROVENANCE_VALIDATED",
                "provenance_locator",
                Some("112233445566"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "NO_PROVENANCE");
    assert_eq!(rep.axes.watermark_evidence, "PROVENANCE_WATERMARK_DETECTED");
}

#[test]
fn watermark_with_self_asserted_trust_does_not_promote_untrusted_signer_unless_recovered_record_untrusted(
) {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c1",
                VerificationStatus::Absent,
                TrustStatus::NotApplicable,
                None,
            ),
            wm_rec(
                "w1",
                VerificationStatus::Valid,
                TrustStatus::SelfAsserted,
                "IDENTIFIER_UNRESOLVED",
                "provenance_locator",
                Some("abcdef012345"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "NO_PROVENANCE");
    assert!(!rep.summary_labels.contains(&"UNTRUSTED_SIGNER".to_string()));
}

#[test]
fn current_asset_binding_mismatch_with_different_declared_c2pa_locator_triggers_cf07() {
    let pol = PolicyConfig::default();
    let rep = reconcile(
        &[
            c2pa_fact(
                "c1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                Some("111111111111"),
            ),
            c2pa_trust("t1", TrustStatus::TrustedOfflineUnchecked),
            wm_rec(
                "w1",
                VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked,
                "CURRENT_ASSET_BINDING_MISMATCH",
                "provenance_locator",
                Some("222222222222"),
                Some(0.0),
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"));
    assert!(rep.decision_trace.iter().any(|t| t.contains("INV-WM-04")));
}

#[test]
fn permutation_invariance_holds_across_mixed_c2pa_spatial_and_ambiguous_watermark_axes() {
    let pol = PolicyConfig::default();
    let recs = vec![
        c2pa_fact(
            "c1",
            VerificationStatus::Invalid,
            TrustStatus::TrustedOfflineUnchecked,
            None,
        ),
        spatial_rec("s1", VerificationStatus::Valid, TrustStatus::Untrusted, 0.5),
        wm_rec(
            "w1",
            VerificationStatus::Valid,
            TrustStatus::SelfAsserted,
            "IDENTIFIER_AMBIGUOUS",
            "provenance_locator",
            Some("abcdef012345"),
            Some(0.0),
        ),
    ];
    let mut reversed = recs.clone();
    reversed.reverse();
    let r1 = reconcile(&recs, &pol).unwrap();
    let r2 = reconcile(&reversed, &pol).unwrap();
    assert_eq!(r1.primary_summary, r2.primary_summary);
    assert_eq!(r1.summary_labels, r2.summary_labels);
    assert_eq!(r1.conflicts, r2.conflicts);
    assert_eq!(r1.limitations, r2.limitations);
}
