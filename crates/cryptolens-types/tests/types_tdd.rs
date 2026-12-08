#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_types::{
    canonical_json_string, sha256_prefixed, CalibrationInfo, CryptolensError, EvidenceClass,
    EvidenceRecord, ExecutionEnvironment, ExecutionMode, SpatialReferenceMode, SubjectRegion,
    SubjectScope, TrustStatus, VerificationStatus,
};
use proptest::prelude::*;
use std::collections::BTreeMap;

fn valid_asset() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn offline_env() -> ExecutionEnvironment {
    ExecutionEnvironment::new(ExecutionMode::OfflineStrict, false, "rust-0.2.0-ref").unwrap()
}

#[test]
fn rejects_non_sha256_asset_id() {
    let err = EvidenceRecord::builder()
        .evidence_id("e-1")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::CryptographicFact)
        .claim_type("c2pa.hard_binding")
        .asset_id("md5:1234")
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("0.92.5")
        .policy_version("1.0.0")
        .execution_environment(offline_env())
        .limitations(vec!["Test limitation.".to_string()])
        .build()
        .unwrap_err();
    assert!(matches!(err, CryptolensError::InvalidAssetId(_)));
}

#[test]
fn rejects_offline_strict_with_network_egress() {
    let err =
        ExecutionEnvironment::new(ExecutionMode::OfflineStrict, true, "rust-ref").unwrap_err();
    assert!(matches!(err, CryptolensError::PolicyViolation(_)));
}

#[test]
fn rejects_nan_or_out_of_range_calibration_score() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.001, 1.001] {
        assert!(CalibrationInfo::new(true, true, Some(bad), None, None, None, None).is_err());
    }
    assert!(CalibrationInfo::new(false, false, Some(0.2), None, None, None, None).is_err());
}

#[test]
fn rejects_root_only_spatial_with_tile_coords() {
    let region = SubjectRegion {
        scope: SubjectScope::TileSet,
        tile_coords: Some(vec![[0, 1]]),
        reference_mode: Some(SpatialReferenceMode::RootOnly),
        detail: None,
    };
    let err = EvidenceRecord::builder()
        .evidence_id("sp-1")
        .evidence_source("spatial")
        .evidence_class(EvidenceClass::SpatialIntegrityProof)
        .claim_type("spatial.merkle")
        .asset_id(valid_asset())
        .subject_region(region)
        .verification_status(VerificationStatus::Invalid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("1.0.0")
        .policy_version("1.0.0")
        .execution_environment(offline_env())
        .limitations(vec!["Root only.".to_string()])
        .build()
        .unwrap_err();
    assert!(matches!(err, CryptolensError::PolicyViolation(_)));
}

#[test]
fn sha256_prefixed_and_canonical_json_are_deterministic() {
    assert_eq!(
        sha256_prefixed(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut m1 = BTreeMap::new();
    m1.insert("b", 2);
    m1.insert("a", 1);
    let mut m2 = BTreeMap::new();
    m2.insert("a", 1);
    m2.insert("b", 2);
    assert_eq!(canonical_json_string(&m1).unwrap(), "{\"a\":1,\"b\":2}");
    assert_eq!(
        canonical_json_string(&m1).unwrap(),
        canonical_json_string(&m2).unwrap()
    );
}

#[test]
fn rejects_probabilistic_calibration_on_deterministic_evidence_class() {
    let cal = CalibrationInfo::new(true, true, Some(0.95), None, None, None, None).unwrap();
    let err = EvidenceRecord::builder()
        .evidence_id("det-prob-1")
        .evidence_source("c2pa-rs")
        .evidence_class(EvidenceClass::CryptographicFact)
        .claim_type("c2pa.hard_binding")
        .asset_id(valid_asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(VerificationStatus::Valid)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("0.92.5")
        .calibration(Some(cal))
        .policy_version("1.0.0")
        .execution_environment(offline_env())
        .limitations(vec![
            "Deterministic check cannot carry probabilistic calibration.".into(),
        ])
        .build()
        .unwrap_err();
    assert!(matches!(err, CryptolensError::PolicyViolation(_)));
}

proptest! {
    #[test]
    fn proptest_valid_unit_scores_roundtrip(s in 0.0f64..=1.0f64) {
        let cal = CalibrationInfo::new(true, true, Some(s), None, Some(1e-4), Some(0.5), Some("temp".into())).unwrap();
        let json = canonical_json_string(&cal).unwrap();
        let back: CalibrationInfo = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(back.is_probabilistic, true);
        prop_assert!(back.score.unwrap() >= 0.0 && back.score.unwrap() <= 1.0);
    }
}
