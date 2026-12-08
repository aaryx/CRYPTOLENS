#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::{
    evaluate_trust_assessment, reconcile, validate_media_bounds, RevocationStatus, TimestampStatus,
    TrustInputs, TrustPolicyConfig, TrustProfile,
};
use cryptolens_types::{
    CalibrationInfo, EvidenceClass, EvidenceRecord, ExecutionEnvironment, ExecutionMode,
    PolicyConfig, SpatialReferenceMode, SubjectRegion, SubjectScope, TrustStatus,
    VerificationStatus,
};
use proptest::prelude::*;
use std::collections::BTreeMap;

fn asset() -> String {
    format!("sha256:{}", "c".repeat(64))
}

fn env_offline() -> ExecutionEnvironment {
    ExecutionEnvironment::new(ExecutionMode::OfflineStrict, false, "rust-0.2.0").unwrap()
}

#[allow(clippy::too_many_arguments)]
fn mk(
    id: &str,
    cls: EvidenceClass,
    claim: &str,
    v: VerificationStatus,
    t: TrustStatus,
    cal: Option<CalibrationInfo>,
    attrs: BTreeMap<String, serde_json::Value>,
    region: SubjectRegion,
) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("policy-suite")
        .evidence_class(cls)
        .claim_type(claim)
        .asset_id(asset())
        .subject_region(region)
        .verification_status(v)
        .trust_status(t)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("1.0.0")
        .calibration(cal)
        .supporting_artifact_hashes(BTreeMap::new())
        .policy_version("1.0.0")
        .execution_environment(env_offline())
        .attributes(attrs)
        .limitations(vec!["Policy unit verification record.".into()])
        .build()
        .unwrap()
}

#[test]
fn trust_policy_validates_bounds_and_profiles() {
    let mut cfg = TrustPolicyConfig::research_only_default(1_765_200_000);
    assert!(cfg.validate().is_ok());

    cfg.allow_self_signed = true;
    assert!(cfg.validate().is_err());

    cfg.allow_self_signed = false;
    cfg.allowed_ekus.clear();
    assert!(cfg.validate().is_err());

    cfg.allowed_ekus.push("1.3.6.1.5.5.7.3.4".into());
    cfg.max_trust_list_age_days = 0;
    assert!(cfg.validate().is_err());

    let user = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    assert_eq!(user.profile, TrustProfile::ExplicitUserTrust);
    assert_ne!(
        user.policy_digest_sha256,
        TrustPolicyConfig::research_only_default(1_765_200_000).policy_digest_sha256
    );
}

#[test]
fn trust_assessment_handles_revoked_expired_tsa_stale_and_wrong_constraints() {
    let mut tp = TrustPolicyConfig::explicit_user_default(1_765_000_000);
    tp.profile = TrustProfile::StandardAligned;
    tp.max_trust_list_age_days = 7;
    let pol = PolicyConfig::default();

    // 1. Revoked leaf -> REVOKED even if signature math valid
    let revoked = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::Revoked,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_100,
        },
        &tp,
        &pol,
    );
    assert_eq!(revoked.resolved_trust_status, TrustStatus::Revoked);
    assert!(!revoked.production_trusted);

    // 2. Expired cert RESCUED by valid trusted RFC 3161 TSA (stapled OCSP good -> TrustedVerified)
    let tsa_rescued = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: false,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::VerifiedTrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_100,
        },
        &tp,
        &pol,
    );
    assert_eq!(
        tsa_rescued.resolved_trust_status,
        TrustStatus::TrustedVerified
    );
    assert!(tsa_rescued.production_trusted);

    // 3. Expired cert with UNTRUSTED TSA -> remains EXPIRED
    let bad_tsa = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: false,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::Untrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_100,
        },
        &tp,
        &pol,
    );
    assert_eq!(bad_tsa.resolved_trust_status, TrustStatus::Expired);

    // 4. Stale trust bundle (> 7 days) downgrades to Unknown -> UNTRUSTED_SIGNER
    let stale = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_000 + 8 * 86_400,
        },
        &tp,
        &pol,
    );
    assert!(stale.trust_list_stale);
    assert_eq!(stale.resolved_trust_status, TrustStatus::Unknown);
    assert!(!stale.production_trusted);

    // 5. Invalid EKU or KeyUsage -> Untrusted
    let bad_eku = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: false,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::SkippedOffline,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_100,
        },
        &tp,
        &pol,
    );
    assert_eq!(bad_eku.resolved_trust_status, TrustStatus::Untrusted);

    // 6. Signature math invalid -> Untrusted
    let bad_sig = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: false,
            path_valid_to_anchor: true,
            anchor_id: Some("ca".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Absent,
            revocation_status: RevocationStatus::SkippedOffline,
            trust_list_issued_epoch: Some(1_765_000_000),
            now_epoch: 1_765_000_100,
        },
        &tp,
        &pol,
    );
    assert_eq!(bad_sig.resolved_trust_status, TrustStatus::Untrusted);
}

#[test]
fn reconcile_enforces_conflicts_spatial_and_abstention_branches() {
    let pol = PolicyConfig::default();

    let mut attrs_human = BTreeMap::new();
    attrs_human.insert(
        "digital_source_type".into(),
        serde_json::json!("digitalCapture"),
    );
    let mut attrs_ai_wm = BTreeMap::new();
    attrs_ai_wm.insert("watermark_kind".into(), serde_json::json!("ai_generated"));
    let mut attrs_rev = BTreeMap::new();
    attrs_rev.insert("revocation_checked".into(), serde_json::json!(true));

    // CF-01 + CF-03 + CF-04 + CF-06 passive conflict + spatial localized
    let rep = reconcile(
        &[
            mk(
                "e1",
                EvidenceClass::CryptographicFact,
                "c2pa.sig",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
                None,
                BTreeMap::new(),
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e2",
                EvidenceClass::TrustPolicyObservation,
                "pki",
                VerificationStatus::Valid,
                TrustStatus::TrustedVerified,
                None,
                attrs_rev,
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e3",
                EvidenceClass::SignerAssertion,
                "actions",
                VerificationStatus::Valid,
                TrustStatus::TrustedVerified,
                None,
                attrs_human,
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e4",
                EvidenceClass::WatermarkOutput,
                "wm",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
                Some(
                    CalibrationInfo::new(true, true, Some(0.97), None, Some(1e-4), Some(0.5), None)
                        .unwrap(),
                ),
                attrs_ai_wm,
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e5",
                EvidenceClass::PassiveForensicPrediction,
                "p1",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
                Some(
                    CalibrationInfo::new(true, true, Some(0.92), None, None, Some(0.5), None)
                        .unwrap(),
                ),
                BTreeMap::new(),
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e6",
                EvidenceClass::PassiveForensicPrediction,
                "p2",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
                Some(
                    CalibrationInfo::new(true, true, Some(0.05), None, None, Some(0.5), None)
                        .unwrap(),
                ),
                BTreeMap::new(),
                SubjectRegion::whole_asset(),
            ),
            mk(
                "e7",
                EvidenceClass::SpatialIntegrityProof,
                "sp",
                VerificationStatus::Invalid,
                TrustStatus::NotApplicable,
                None,
                BTreeMap::new(),
                SubjectRegion {
                    scope: SubjectScope::TileSet,
                    tile_coords: Some(vec![[0, 1]]),
                    reference_mode: Some(SpatialReferenceMode::FullLeaves),
                    detail: None,
                },
            ),
        ],
        &pol,
    )
    .unwrap();

    assert_eq!(rep.primary_summary, "SPATIAL_INTEGRITY_VIOLATION");
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-01_")));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-03_")));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-04_")));
    assert!(rep
        .conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-06_")));

    // Passive score threshold discrimination (0.05 < 0.5 does NOT trigger CF-02, 0.92 >= 0.5 DOES)
    let passive_low = mk(
        "p-low",
        EvidenceClass::PassiveForensicPrediction,
        "p_low",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        Some(CalibrationInfo::new(true, true, Some(0.05), None, None, Some(0.5), None).unwrap()),
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    let crypto_ok = mk(
        "c-ok",
        EvidenceClass::CryptographicFact,
        "c_ok",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    let trust_ok = mk(
        "t-ok",
        EvidenceClass::TrustPolicyObservation,
        "t_ok",
        VerificationStatus::Valid,
        TrustStatus::TrustedVerified,
        None,
        {
            let mut m = BTreeMap::new();
            m.insert("revocation_checked".into(), serde_json::json!(true));
            m
        },
        SubjectRegion::whole_asset(),
    );
    let rep_low = reconcile(&[crypto_ok.clone(), trust_ok.clone(), passive_low], &pol).unwrap();
    assert!(!rep_low
        .conflicts
        .iter()
        .any(|c| c.conflict_code.starts_with("CF-06_")));
    assert_eq!(rep_low.axes.forensic_suspicion, "LOW_ANOMALY");
    assert_eq!(rep.axes.forensic_suspicion, "ELEVATED_ANOMALY_CALIBRATED");

    // Permutation invariance checks canonical evidence ordering
    let rep_perm_a = reconcile(&[crypto_ok.clone(), trust_ok.clone()], &pol).unwrap();
    let rep_perm_b = reconcile(&[trust_ok, crypto_ok.clone()], &pol).unwrap();
    assert_eq!(rep_perm_a.observations[0].evidence_id, "c-ok");
    assert_eq!(rep_perm_a.observations, rep_perm_b.observations);
    assert_eq!(rep_perm_a.report_id, rep_perm_b.report_id);

    // Revoked signer propagates to signer_trust axis when binding exists
    let revoked_rec = mk(
        "rev-1",
        EvidenceClass::TrustPolicyObservation,
        "pki",
        VerificationStatus::Invalid,
        TrustStatus::Revoked,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    let rep_rev = reconcile(&[crypto_ok, revoked_rec], &pol).unwrap();
    assert_eq!(rep_rev.axes.signer_trust, "REVOKED_SIGNER");
}

#[test]
fn reconcile_rejects_duplicate_ids_mismatched_assets_and_policy_versions() {
    let pol = PolicyConfig::default();
    let r1 = mk(
        "dup",
        EvidenceClass::CryptographicFact,
        "c1",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    let r2 = mk(
        "dup",
        EvidenceClass::WatermarkOutput,
        "w1",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    assert!(reconcile(&[r1.clone(), r2], &pol).is_err());

    let mut r3 = mk(
        "ok2",
        EvidenceClass::WatermarkOutput,
        "w1",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    r3.asset_id = format!("sha256:{}", "f".repeat(64));
    assert!(reconcile(&[r1.clone(), r3], &pol).is_err());

    let mut r4 = mk(
        "ok3",
        EvidenceClass::WatermarkOutput,
        "w1",
        VerificationStatus::Absent,
        TrustStatus::NotApplicable,
        None,
        BTreeMap::new(),
        SubjectRegion::whole_asset(),
    );
    r4.policy_version = "2.0.0".into();
    assert!(reconcile(&[r1, r4], &pol).is_err());
}

proptest! {
    #[test]
    fn proptest_bounds_checked_u64_never_panics(bytes in 0usize..100_000_000, w in 0u32..200_000, h in 0u32..200_000) {
        let pol = PolicyConfig::default();
        let res = validate_media_bounds(bytes, w, h, &pol);
        prop_assert!(matches!(res, None | Some("FAILED_FILE_SIZE_BOUNDS") | Some("FAILED_INVALID_DIMENSIONS") | Some("FAILED_DECOMPRESSION_PIXEL_BOMB") | Some("DEGRADED_BELOW_MIN_DIMENSION")));
    }
}
