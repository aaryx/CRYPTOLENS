#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::{
    evaluate_trust_assessment, reconcile, validate_media_bounds, RevocationStatus, TimestampStatus,
    TrustInputs, TrustPolicyConfig, TrustProfile,
};
use cryptolens_types::{
    EvidenceClass, EvidenceRecord, ExecutionEnvironment, ExecutionMode, PolicyConfig,
    SubjectRegion, TrustStatus, VerificationStatus,
};

fn asset() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn env() -> ExecutionEnvironment {
    ExecutionEnvironment::new(ExecutionMode::OfflineStrict, false, "rust-0.2.0-ref").unwrap()
}

fn mk(
    id: &str,
    cls: EvidenceClass,
    claim: &str,
    v: VerificationStatus,
    t: TrustStatus,
) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("rust-c2pa")
        .evidence_class(cls)
        .claim_type(claim)
        .asset_id(asset())
        .subject_region(SubjectRegion::whole_asset())
        .verification_status(v)
        .trust_status(t)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("0.92.5")
        .policy_version("1.0.0")
        .execution_environment(env())
        .limitations(vec!["Test record.".to_string()])
        .build()
        .unwrap()
}

#[test]
fn bounds_check_catches_pixel_bomb_without_u32_overflow() {
    let pol = PolicyConfig::default();
    assert_eq!(
        validate_media_bounds(1024, 100_000, 100_000, &pol),
        Some("FAILED_DECOMPRESSION_PIXEL_BOMB")
    );
    assert_eq!(
        validate_media_bounds(0, 100, 100, &pol),
        Some("FAILED_FILE_SIZE_BOUNDS")
    );
    assert_eq!(
        validate_media_bounds(1024, 32, 128, &pol),
        Some("DEGRADED_BELOW_MIN_DIMENSION")
    );
    assert_eq!(validate_media_bounds(1024, 512, 512, &pol), None);
}

#[test]
fn research_only_trust_profile_cannot_be_marked_production_trusted() {
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let assessment = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("cryptolens-research-ca.test".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::SkippedOffline,
            trust_list_issued_epoch: Some(1_765_100_000),
            now_epoch: 1_765_200_000,
        },
        &tp,
        &PolicyConfig::default(),
    );
    assert_eq!(assessment.profile, TrustProfile::ResearchOnlyTest);
    assert_eq!(
        assessment.resolved_trust_status,
        TrustStatus::TrustedOfflineUnchecked
    );
    assert!(!assessment.production_trusted);
    assert!(assessment
        .policy_notes
        .iter()
        .any(|n| n.contains("Research-only")));
}

#[test]
fn expired_cert_without_tsa_cannot_pass_even_with_valid_signature_math() {
    let tp = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    let assessment = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("user-ca".into()),
            within_validity_period: false,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_100_000),
            now_epoch: 1_765_200_000,
        },
        &tp,
        &PolicyConfig::default(),
    );
    assert_eq!(assessment.resolved_trust_status, TrustStatus::Expired);
}

#[test]
fn reconcile_matches_missing_provenance_and_untrusted_signer_invariants() {
    let pol = PolicyConfig::default();
    let rep_absent = reconcile(
        &[mk(
            "e1",
            EvidenceClass::CryptographicFact,
            "c2pa.manifest",
            VerificationStatus::Absent,
            TrustStatus::NotApplicable,
        )],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_absent.primary_summary, "NO_PROVENANCE");
    assert!(!rep_absent
        .summary_labels
        .contains(&"INVALID_PROVENANCE".to_string()));

    let rep_untrusted = reconcile(
        &[
            mk(
                "e1",
                EvidenceClass::CryptographicFact,
                "c2pa.hard_binding",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
            ),
            mk(
                "e2",
                EvidenceClass::TrustPolicyObservation,
                "pki.x509",
                VerificationStatus::Invalid,
                TrustStatus::Untrusted,
            ),
        ],
        &pol,
    )
    .unwrap();
    assert_eq!(rep_untrusted.primary_summary, "UNTRUSTED_SIGNER");
    assert!(!rep_untrusted
        .summary_labels
        .contains(&"VERIFIED_PROVENANCE".to_string()));
}
