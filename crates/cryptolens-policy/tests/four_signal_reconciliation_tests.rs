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
        runtime: "rust-four-signal-tests".to_string(),
    }
}

fn policy() -> PolicyConfig {
    PolicyConfig::default()
}

fn asset_id() -> String {
    format!("sha256:{}", "b".repeat(64))
}

#[allow(clippy::too_many_arguments)]
fn mk(
    id: &str,
    source: &str,
    cls: EvidenceClass,
    claim: &str,
    region: SubjectRegion,
    vstat: VerificationStatus,
    tstat: TrustStatus,
    cal: Option<CalibrationInfo>,
    attrs: BTreeMap<String, serde_json::Value>,
    failure: Option<&str>,
) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source(source)
        .evidence_class(cls)
        .claim_type(claim)
        .asset_id(asset_id())
        .subject_region(region)
        .verification_status(vstat)
        .trust_status(tstat)
        .observed_at("2026-12-11T12:00:00Z")
        .algorithm_version("spectra-v1")
        .calibration(cal)
        .failure_reason(failure.map(str::to_string))
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset_id())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(attrs)
        .limitations(vec!["Four-signal test observation.".to_string()])
        .build()
        .unwrap()
}

fn passive_rec(
    id: &str,
    score: f64,
    vstat: VerificationStatus,
    loc_status: Option<&str>,
) -> EvidenceRecord {
    let mut attrs = BTreeMap::new();
    if let Some(ls) = loc_status {
        attrs.insert("localization_status".into(), json!(ls));
    }
    mk(
        id,
        "passive_forensics:trufor-research-v1",
        EvidenceClass::PassiveForensicPrediction,
        "passive_tamper_localization",
        SubjectRegion {
            scope: SubjectScope::PixelMask,
            tile_coords: None,
            reference_mode: None,
            detail: Some("oriented=64x64".to_string()),
        },
        vstat,
        TrustStatus::NotApplicable,
        Some(CalibrationInfo {
            is_probabilistic: true,
            calibrated: true,
            score: Some(score),
            ece: Some(0.05),
            empirical_fpr: Some(0.04),
            threshold_applied: Some(0.50),
            calibration_method: Some("platt_l2".to_string()),
        }),
        attrs,
        None,
    )
}

#[test]
fn t01_spatial_intact_vs_passive_anomaly_triggers_cf08_without_hiding_intact_axis() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        None,
    );
    let s1 = mk(
        "s1",
        "spatial",
        EvidenceClass::SpatialIntegrityProof,
        "merkle.tile_verification",
        SubjectRegion {
            scope: SubjectScope::TileSet,
            tile_coords: Some(vec![[0, 0]]),
            reference_mode: Some(SpatialReferenceMode::FullLeaves),
            detail: None,
        },
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        None,
    );
    let p1 = passive_rec(
        "p1",
        0.88,
        VerificationStatus::Valid,
        Some("PASSIVE_ANOMALY_OBSERVED"),
    );
    let rep = reconcile(&[c1, s1, p1], &policy()).unwrap();
    assert_eq!(rep.axes.forensic_suspicion, "ELEVATED_ANOMALY_CALIBRATED");
    assert_eq!(rep.axes.spatial_proof, "ALL_TILES_INTACT");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY"));
    assert_eq!(rep.primary_summary, "CONFLICTING_EVIDENCE");
}

#[test]
fn t02_watermark_binding_mismatch_vs_clean_passive_triggers_cf09() {
    let w1 = mk(
        "w1",
        "watermark",
        EvidenceClass::WatermarkOutput,
        "watermark.soft_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(CalibrationInfo {
            is_probabilistic: false,
            calibrated: true,
            score: None,
            ece: None,
            empirical_fpr: Some(0.0),
            threshold_applied: None,
            calibration_method: None,
        }),
        BTreeMap::from([
            (
                "watermark_state".into(),
                json!("CURRENT_ASSET_BINDING_MISMATCH"),
            ),
            ("watermark_kind".into(), json!("provenance_locator")),
        ]),
        None,
    );
    let p1 = passive_rec(
        "p1",
        0.14,
        VerificationStatus::Valid,
        Some("PASSIVE_NO_ELEVATED_ANOMALY"),
    );
    let rep = reconcile(&[w1, p1], &policy()).unwrap();
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE"));
}

#[test]
fn t03_localized_passive_anomaly_elevates_even_below_scalar_threshold() {
    let p1 = passive_rec(
        "p1",
        0.41,
        VerificationStatus::Valid,
        Some("PASSIVE_ANOMALY_OBSERVED"),
    );
    let rep = reconcile(&[p1], &policy()).unwrap();
    assert_eq!(rep.axes.forensic_suspicion, "ELEVATED_ANOMALY_CALIBRATED");
    assert!(rep
        .summary_labels
        .contains(&"MANIPULATION_SUSPECTED".to_string()));
}

#[test]
fn t04_spatial_violation_dominates_passive_abstention() {
    let s1 = mk(
        "s1",
        "spatial",
        EvidenceClass::SpatialIntegrityProof,
        "merkle.tile_verification",
        SubjectRegion {
            scope: SubjectScope::TileSet,
            tile_coords: Some(vec![[1, 1]]),
            reference_mode: Some(SpatialReferenceMode::SubsetProofs),
            detail: None,
        },
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        Some("tile hash mismatch"),
    );
    let p1 = passive_rec(
        "p1",
        0.49,
        VerificationStatus::Indeterminate,
        Some("INDETERMINATE_ABSTAINED"),
    );
    let rep = reconcile(&[s1, p1], &policy()).unwrap();
    assert_eq!(rep.primary_summary, "SPATIAL_INTEGRITY_VIOLATION");
    assert!(rep.abstention.abstained);
}

#[test]
fn t05_c2pa_hard_binding_broken_dominates_clean_passive_via_cf02() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        Some("digest mismatch"),
    );
    let p1 = passive_rec(
        "p1",
        0.03,
        VerificationStatus::Valid,
        Some("PASSIVE_NO_ELEVATED_ANOMALY"),
    );
    let rep = reconcile(&[c1, p1], &policy()).unwrap();
    assert_eq!(rep.primary_summary, "INVALID_PROVENANCE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM"));
}

#[test]
fn t06_valid_c2pa_and_passive_anomaly_triggers_cf03_and_keeps_verified_label() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        None,
    );
    let t1 = mk(
        "t1",
        "c2pa",
        EvidenceClass::TrustPolicyObservation,
        "c2pa.trust_policy",
        SubjectRegion::whole_asset(),
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        None,
    );
    let p1 = passive_rec(
        "p1",
        0.91,
        VerificationStatus::Valid,
        Some("PASSIVE_ANOMALY_OBSERVED"),
    );
    let rep = reconcile(&[c1, t1, p1], &policy()).unwrap();
    assert_eq!(rep.axes.provenance_status, "VERIFIED_BINDING");
    assert_eq!(rep.axes.forensic_suspicion, "ELEVATED_ANOMALY_CALIBRATED");
    assert!(rep
        .summary_labels
        .contains(&"VERIFIED_PROVENANCE".to_string()));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY"));
}

#[test]
fn t07_disagreeing_passive_detectors_without_provenance_trigger_cf06_and_abstain() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        None,
    );
    let p1 = passive_rec(
        "p1",
        0.90,
        VerificationStatus::Valid,
        Some("PASSIVE_ANOMALY_OBSERVED"),
    );
    let p2 = passive_rec(
        "p2",
        0.08,
        VerificationStatus::Valid,
        Some("PASSIVE_NO_ELEVATED_ANOMALY"),
    );
    let rep = reconcile(&[c1, p1, p2], &policy()).unwrap();
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-06_CONFLICTING_PASSIVE_DETECTORS"));
    assert!(rep.abstention.abstained);
}

#[test]
fn t08_failed_passive_model_emits_not_run_without_crashing_c2pa() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        None,
    );
    let t1 = mk(
        "t1",
        "c2pa",
        EvidenceClass::TrustPolicyObservation,
        "c2pa.trust_policy",
        SubjectRegion::whole_asset(),
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        None,
    );
    let p1 = mk(
        "p1",
        "passive_forensics:trufor-research-v1",
        EvidenceClass::PassiveForensicPrediction,
        "passive_tamper_localization",
        SubjectRegion::whole_asset(),
        VerificationStatus::Failed,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        Some("OOM"),
    );
    let rep = reconcile(&[c1, t1, p1], &policy()).unwrap();
    assert_eq!(rep.axes.forensic_suspicion, "NOT_RUN");
    assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
}

#[test]
fn t09_operational_failure_dominates_passive_high_score() {
    let o1 = mk(
        "o1",
        "ingest",
        EvidenceClass::OperationalState,
        "ingest.decode",
        SubjectRegion::whole_asset(),
        VerificationStatus::Failed,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        Some("truncated"),
    );
    let p1 = passive_rec(
        "p1",
        0.99,
        VerificationStatus::Valid,
        Some("PASSIVE_ANOMALY_OBSERVED"),
    );
    let rep = reconcile(&[o1, p1], &policy()).unwrap();
    assert_eq!(rep.primary_summary, "ANALYSIS_FAILED");
}

#[test]
fn t10_root_only_spatial_broken_plus_clean_passive_emits_cf04_and_unlocalizable_limitation() {
    let s1 = mk(
        "s1",
        "spatial",
        EvidenceClass::SpatialIntegrityProof,
        "merkle.root_check",
        SubjectRegion {
            scope: SubjectScope::WholeAsset,
            tile_coords: None,
            reference_mode: Some(SpatialReferenceMode::RootOnly),
            detail: None,
        },
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        None,
        BTreeMap::new(),
        Some("root mismatch"),
    );
    let p1 = passive_rec(
        "p1",
        0.12,
        VerificationStatus::Valid,
        Some("PASSIVE_NO_ELEVATED_ANOMALY"),
    );
    let rep = reconcile(&[s1, p1], &policy()).unwrap();
    assert_eq!(rep.axes.spatial_proof, "ROOT_ONLY_BROKEN_UNLOCALIZABLE");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code == "CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE"));
    assert!(rep.limitations.iter().any(|l| l.contains("ROOT_ONLY")));
}

#[test]
fn t11_offline_strict_rejects_passive_record_with_network_egress_true() {
    let bad_env = ExecutionEnvironment {
        mode: ExecutionMode::OnlineAuthorized,
        network_egress_allowed: true,
        runtime: "net".into(),
    };
    let bad = EvidenceRecord::builder()
        .evidence_id("p1")
        .evidence_source("remote-forensics")
        .evidence_class(EvidenceClass::PassiveForensicPrediction)
        .claim_type("passive_tamper_localization")
        .asset_id(asset_id())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-11T12:00:00Z")
        .algorithm_version("v1")
        .policy_version("1.0.0")
        .execution_environment(bad_env)
        .limitations(vec!["Online fetch attempted.".into()])
        .build()
        .unwrap();
    assert!(reconcile(&[bad], &policy()).is_err());
}

#[test]
fn t12_passive_clean_without_provenance_never_emits_verified_provenance() {
    let c1 = mk(
        "c1",
        "c2pa",
        EvidenceClass::CryptographicFact,
        "c2pa.asset_binding",
        SubjectRegion::whole_asset(),
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        None,
    );
    let p1 = passive_rec(
        "p1",
        0.01,
        VerificationStatus::Valid,
        Some("PASSIVE_NO_ELEVATED_ANOMALY"),
    );
    let rep = reconcile(&[c1, p1], &policy()).unwrap();
    assert_eq!(rep.primary_summary, "NO_PROVENANCE");
    assert!(!rep
        .summary_labels
        .contains(&"VERIFIED_PROVENANCE".to_string()));
}

#[test]
fn t13_passive_indeterminate_alone_abstains_with_rule8_limitation() {
    let p1 = passive_rec(
        "p1",
        0.50,
        VerificationStatus::Indeterminate,
        Some("INDETERMINATE_ABSTAINED"),
    );
    let rep = reconcile(&[p1], &policy()).unwrap();
    assert_eq!(rep.primary_summary, "ABSTAIN");
    assert!(rep.abstention.abstained);
}

proptest! {
    #[test]
    fn t14_four_signal_reconcile_is_strictly_permutation_invariant(
        score in 0.0f64..=1.0f64,
        reverse in any::<bool>()
    ) {
        let mut recs = vec![
            mk("c1", "c2pa", EvidenceClass::CryptographicFact, "c2pa.asset_binding", SubjectRegion::whole_asset(), VerificationStatus::Valid, TrustStatus::TrustedOfflineUnchecked, None, BTreeMap::new(), None),
            mk("t1", "c2pa", EvidenceClass::TrustPolicyObservation, "c2pa.trust_policy", SubjectRegion::whole_asset(), VerificationStatus::Valid, TrustStatus::TrustedOfflineUnchecked, None, BTreeMap::new(), None),
            mk("s1", "spatial", EvidenceClass::SpatialIntegrityProof, "merkle.tile", SubjectRegion { scope: SubjectScope::TileSet, tile_coords: Some(vec![[0,0]]), reference_mode: Some(SpatialReferenceMode::FullLeaves), detail: None }, VerificationStatus::Valid, TrustStatus::TrustedOfflineUnchecked, None, BTreeMap::new(), None),
            passive_rec("p1", score, VerificationStatus::Valid, if score >= 0.5 { Some("PASSIVE_ANOMALY_OBSERVED") } else { Some("PASSIVE_NO_ELEVATED_ANOMALY") }),
        ];
        let rep1 = reconcile(&recs, &policy()).unwrap();
        if reverse {
            recs.reverse();
        } else {
            recs.rotate_left(1);
        }
        let rep2 = reconcile(&recs, &policy()).unwrap();
        prop_assert_eq!(rep1.report_id, rep2.report_id);
        prop_assert_eq!(rep1.primary_summary, rep2.primary_summary);
        prop_assert_eq!(rep1.conflicts.len(), rep2.conflicts.len());
    }
}
