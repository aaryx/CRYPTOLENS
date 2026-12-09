#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::reconcile;
use cryptolens_types::{
    CalibrationInfo, EvidenceClass, EvidenceRecord, ExecutionEnvironment, ExecutionMode,
    PolicyConfig, SpatialReferenceMode, SubjectRegion, TrustStatus, VerificationStatus,
};
use serde_json::json;
use std::collections::BTreeMap;

fn env() -> ExecutionEnvironment {
    ExecutionEnvironment {
        mode: ExecutionMode::OfflineStrict,
        network_egress_allowed: false,
        runtime: "rust-test".into(),
    }
}

fn asset() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn spatial_rec(
    id: &str,
    scope: cryptolens_types::SubjectScope,
    mode: SpatialReferenceMode,
    ver: VerificationStatus,
    trust: TrustStatus,
    cov: Option<f64>,
) -> EvidenceRecord {
    let mut attrs = BTreeMap::new();
    if let Some(c) = cov {
        attrs.insert("spatial_coverage".into(), json!(c));
    }
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("cryptolens-spatial")
        .evidence_class(EvidenceClass::SpatialIntegrityProof)
        .claim_type("spatial.merkle_proof")
        .asset_id(asset())
        .subject_region(SubjectRegion {
            scope,
            tile_coords: None,
            reference_mode: Some(mode),
            detail: None,
        })
        .verification_status(ver)
        .trust_status(trust)
        .observed_at("2026-12-09T12:00:00Z")
        .algorithm_version("cryptolens.spatial.merkle.v1")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(attrs)
        .limitations(vec!["Spatial policy evaluation.".into()])
        .build()
        .unwrap()
}

#[test]
fn root_only_invalid_sets_unlocalizable_axis_distinct_from_localized_violation() {
    let pol = PolicyConfig::default();
    let root_bad = spatial_rec(
        "sp-root-bad",
        cryptolens_types::SubjectScope::WholeAsset,
        SpatialReferenceMode::RootOnly,
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(0.0),
    );
    let rep_root = reconcile(&[root_bad], &pol).unwrap();
    assert_eq!(
        rep_root.axes.spatial_proof,
        "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
    );
    assert_eq!(rep_root.primary_summary, "SPATIAL_INTEGRITY_VIOLATION");

    let full_bad = spatial_rec(
        "sp-full-bad",
        cryptolens_types::SubjectScope::TileSet,
        SpatialReferenceMode::FullLeaves,
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(1.0),
    );
    let rep_full = reconcile(&[full_bad], &pol).unwrap();
    assert_eq!(rep_full.axes.spatial_proof, "SPATIAL_VIOLATION_LOCALIZED");
}

#[test]
fn root_only_intact_and_full_leaves_valid_distinguished() {
    let pol = PolicyConfig::default();
    let r1 = spatial_rec(
        "sp-root-ok",
        cryptolens_types::SubjectScope::WholeAsset,
        SpatialReferenceMode::RootOnly,
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(1.0),
    );
    assert_eq!(
        reconcile(&[r1], &pol).unwrap().axes.spatial_proof,
        "ROOT_ONLY_INTACT"
    );

    let r2 = spatial_rec(
        "sp-full-ok",
        cryptolens_types::SubjectScope::WholeAsset,
        SpatialReferenceMode::FullLeaves,
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(1.0),
    );
    assert_eq!(
        reconcile(&[r2], &pol).unwrap().axes.spatial_proof,
        "ALL_TILES_INTACT"
    );
}

#[test]
fn untrusted_spatial_ref_and_partial_coverage_emit_explicit_invariants() {
    let pol = PolicyConfig::default();
    let sp = spatial_rec(
        "sp-subset-untr",
        cryptolens_types::SubjectScope::TileSet,
        SpatialReferenceMode::SubsetProofs,
        VerificationStatus::Valid,
        TrustStatus::Untrusted,
        Some(0.25),
    );
    let rep = reconcile(&[sp], &pol).unwrap();
    assert_eq!(rep.primary_summary, "UNTRUSTED_SIGNER");
    assert!(rep.limitations.iter().any(|l| l.contains("INV-SP-06")));
    assert!(rep.limitations.iter().any(|l| l.contains("INV-SP-03")));
}

#[test]
fn crypto_broken_plus_valid_spatial_and_spatial_vs_clean_passive_conflicts_trigger() {
    let pol = PolicyConfig::default();
    let sp_bad = spatial_rec(
        "sp-bad",
        cryptolens_types::SubjectScope::WholeAsset,
        SpatialReferenceMode::FullLeaves,
        VerificationStatus::Invalid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(1.0),
    );
    let sp_ok = spatial_rec(
        "sp-ok",
        cryptolens_types::SubjectScope::WholeAsset,
        SpatialReferenceMode::FullLeaves,
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        Some(1.0),
    );
    let pf_clean = EvidenceRecord::builder()
        .evidence_id("pf-clean")
        .evidence_source("passive-ref")
        .evidence_class(EvidenceClass::PassiveForensicPrediction)
        .claim_type("forensic.tamper_map")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-09T12:00:00Z")
        .algorithm_version("passive-v1")
        .calibration(Some(CalibrationInfo {
            is_probabilistic: true,
            calibrated: true,
            score: Some(0.05),
            ece: None,
            empirical_fpr: None,
            threshold_applied: Some(0.5),
            calibration_method: None,
        }))
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Calibrated threshold.".into()])
        .build()
        .unwrap();

    let rep = reconcile(&[sp_bad, sp_ok, pf_clean], &pol).unwrap();
    let codes: Vec<&str> = rep
        .conflicts
        .iter()
        .map(|c| c.conflict_code.as_str())
        .collect();
    assert!(codes.contains(&"CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE"));
    assert!(codes.contains(&"CF-06_CONFLICTING_SAME_CLASS_RECORDS"));
}

#[test]
fn historical_ingredient_failure_preserves_outer_verified_provenance_and_trace() {
    let pol = PolicyConfig::default();
    let c2pa_ok = EvidenceRecord::builder()
        .evidence_id("c2pa-outer")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::CryptographicFact)
        .claim_type("c2pa.asset_binding")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T12:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Offline check.".into()])
        .build()
        .unwrap();
    let ing_fail = EvidenceRecord::builder()
        .evidence_id("ing-fail")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::SignerAssertion)
        .claim_type("c2pa.ingredient_history_validation")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Invalid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-09T12:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Historical ancestor failure.".into()])
        .build()
        .unwrap();

    let trust_ok = EvidenceRecord::builder()
        .evidence_id("c2pa-trust")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::TrustPolicyObservation)
        .claim_type("c2pa.trust_policy")
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::TrustedOfflineUnchecked)
        .observed_at("2026-12-09T12:00:00Z")
        .algorithm_version("c2pa-0.92.5")
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Offline trust anchor checked.".into()])
        .build()
        .unwrap();

    let rep = reconcile(&[c2pa_ok, trust_ok, ing_fail], &pol).unwrap();
    assert_eq!(rep.primary_summary, "VERIFIED_PROVENANCE");
    assert!(rep
        .decision_trace
        .iter()
        .any(|t| t.contains("c2pa.ingredient_history_validation")));
}
