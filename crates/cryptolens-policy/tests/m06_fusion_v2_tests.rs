#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::{reconcile_v2, BelnapState, Predicate};
use cryptolens_types::{
    CalibrationInfo, EvidenceClass, EvidenceRecord, ExecutionEnvironment, ExecutionMode,
    PolicyConfig, SpatialReferenceMode, SubjectRegion, SubjectScope, TrustStatus,
    VerificationStatus,
};
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;

fn asset() -> String {
    format!("sha256:{}", "d".repeat(64))
}

fn env() -> ExecutionEnvironment {
    ExecutionEnvironment {
        mode: ExecutionMode::OfflineStrict,
        network_egress_allowed: false,
        runtime: "m06-rust-test".into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk(
    id: &str,
    cls: EvidenceClass,
    claim: &str,
    vstat: VerificationStatus,
    tstat: TrustStatus,
    region: SubjectRegion,
    cal: Option<CalibrationInfo>,
    attrs: BTreeMap<String, serde_json::Value>,
) -> EvidenceRecord {
    EvidenceRecord::builder()
        .evidence_id(id)
        .evidence_source("m06-rust-fixture")
        .evidence_class(cls)
        .claim_type(claim)
        .asset_id(asset())
        .subject_region(region)
        .verification_status(vstat)
        .trust_status(tstat)
        .observed_at("2026-12-11T15:00:00Z")
        .algorithm_version("2.0.0")
        .calibration(cal)
        .failure_reason(None)
        .supporting_artifact_hashes(BTreeMap::from([("input".into(), asset())]))
        .policy_version("1.0.0")
        .execution_environment(env())
        .attributes(attrs)
        .limitations(vec!["M06 Rust test fixture.".to_string()])
        .build()
        .expect("valid evidence record")
}

#[test]
fn v2_shared_manifest_dependency_collapses_duplicate_corroborators() {
    let mut a1 = BTreeMap::new();
    a1.insert("watermark_kind".into(), json!("provenance"));
    a1.insert("shared_manifest_id".into(), json!("manifest-xyz"));
    a1.insert("dependency_ids".into(), json!([]));

    let mut a2 = BTreeMap::new();
    a2.insert("shared_manifest_id".into(), json!("manifest-xyz"));
    a2.insert("dependency_ids".into(), json!(["wm-1"]));

    let wm = mk(
        "wm-1",
        EvidenceClass::WatermarkOutput,
        "watermark_locator",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        Some(CalibrationInfo {
            is_probabilistic: true,
            calibrated: true,
            score: Some(0.92),
            ece: None,
            empirical_fpr: Some(0.001),
            threshold_applied: None,
            calibration_method: None,
        }),
        a1,
    );

    let c2pa = mk(
        "c2pa-1",
        EvidenceClass::CryptographicFact,
        "hard_binding",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        a2.clone(),
    );

    let mut a3 = a2;
    a3.insert("dependency_ids".into(), json!(["c2pa-1"]));
    let sp = mk(
        "sp-1",
        EvidenceClass::SpatialIntegrityProof,
        "spatial_merkle",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion {
            scope: SubjectScope::WholeAsset,
            tile_coords: None,
            reference_mode: Some(SpatialReferenceMode::FullLeaves),
            detail: None,
        },
        None,
        a3,
    );

    let rep = reconcile_v2(&[wm, c2pa, sp], &PolicyConfig::default()).expect("reconcile v2");
    assert!(!rep.dependency_graph.cycle_detected);
    assert!(rep.dependency_graph.missing_dependency_ids.is_empty());
    assert!(rep
        .dependency_graph
        .shared_ancestor_groups
        .contains_key("manifest-xyz"));
    assert_eq!(rep.dependency_graph.collapsed_duplicate_evidence.len(), 2);
}

#[test]
fn v2_cycle_and_missing_dep_flagged_and_trigger_abstain_without_hiding_crypto_fail() {
    let mut a1 = BTreeMap::new();
    a1.insert("dependency_ids".into(), json!(["e2"]));
    let e1 = mk(
        "e1",
        EvidenceClass::CryptographicFact,
        "hard_binding",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        a1,
    );

    let mut a2 = BTreeMap::new();
    a2.insert("dependency_ids".into(), json!(["e1", "ghost-99"]));
    let e2 = mk(
        "e2",
        EvidenceClass::TrustPolicyObservation,
        "signer_trust",
        VerificationStatus::Valid,
        TrustStatus::TrustedOfflineUnchecked,
        SubjectRegion::whole_asset(),
        None,
        a2,
    );

    let rep = reconcile_v2(&[e1, e2], &PolicyConfig::default()).expect("v2");
    assert!(rep.dependency_graph.cycle_detected);
    assert_eq!(
        rep.dependency_graph.missing_dependency_ids,
        vec!["ghost-99".to_string()]
    );
    assert!(rep
        .discrepancies
        .iter()
        .any(|d| d.rule_code == "OP-01_CYCLIC_OR_MISSING_DEPENDENCY"));
    assert_eq!(rep.selective_decision.decision, "ABSTAIN");
}

#[test]
fn v2_cf08_is_non_contradictory_and_abstention_never_masks_hard_violation() {
    let sp = mk(
        "sp-intact",
        EvidenceClass::SpatialIntegrityProof,
        "spatial_merkle",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        BTreeMap::new(),
    );

    let mut p_attr = BTreeMap::new();
    p_attr.insert(
        "localization_status".into(),
        json!("PASSIVE_ANOMALY_OBSERVED"),
    );
    let passive = mk(
        "pas-1",
        EvidenceClass::PassiveForensicPrediction,
        "passive_localization",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        Some(CalibrationInfo {
            is_probabilistic: true,
            calibrated: true,
            score: Some(0.9),
            ece: None,
            empirical_fpr: None,
            threshold_applied: Some(0.76),
            calibration_method: None,
        }),
        p_attr,
    );

    let rep = reconcile_v2(&[sp, passive], &PolicyConfig::default()).expect("cf08");
    let cf08 = rep
        .discrepancies
        .iter()
        .find(|d| d.rule_code == "CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY")
        .expect("cf08 present");
    assert_eq!(cf08.discrepancy_class, "SCOPE_DIFFERENCE_NON_CONTRADICTORY");
    assert!(!cf08.is_logical_contradiction);

    let bad_c2pa = mk(
        "bad-c2pa",
        EvidenceClass::CryptographicFact,
        "hard_binding",
        VerificationStatus::Invalid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        BTreeMap::new(),
    );
    let indet_pas = mk(
        "indet-pas",
        EvidenceClass::PassiveForensicPrediction,
        "passive_localization",
        VerificationStatus::Indeterminate,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        BTreeMap::new(),
    );

    let rep2 = reconcile_v2(&[bad_c2pa, indet_pas], &PolicyConfig::default()).expect("broken");
    assert_eq!(rep2.selective_decision.decision, "INVALID_PROVENANCE");
    assert!(!rep2.selective_decision.abstention_triggered);
    let _ = (BelnapState::Neither, Predicate::PassiveVisualAnomaly);
}

#[test]
fn v2_enforces_graph_node_bounds_and_rejects_excess() {
    let too_many: Vec<_> = (0..257)
        .map(|i| {
            mk(
                &format!("n-{i:04}"),
                EvidenceClass::OperationalState,
                "op.health",
                VerificationStatus::Valid,
                TrustStatus::NotApplicable,
                SubjectRegion::whole_asset(),
                None,
                BTreeMap::new(),
            )
        })
        .collect();
    assert!(reconcile_v2(&too_many, &PolicyConfig::default()).is_err());
}

#[test]
fn v2_tp01_expired_and_untrusted_signers_preserve_non_verified_status() {
    for ts in [
        TrustStatus::Expired,
        TrustStatus::Untrusted,
        TrustStatus::Revoked,
    ] {
        let c1 = mk(
            "c1",
            EvidenceClass::CryptographicFact,
            "c2pa.hard_binding",
            VerificationStatus::Valid,
            TrustStatus::NotApplicable,
            SubjectRegion::whole_asset(),
            None,
            BTreeMap::new(),
        );
        let t1 = mk(
            "t1",
            EvidenceClass::TrustPolicyObservation,
            "c2pa.signer_trust",
            VerificationStatus::Indeterminate,
            ts,
            SubjectRegion::whole_asset(),
            None,
            BTreeMap::new(),
        );
        let rep = reconcile_v2(&[c1, t1], &PolicyConfig::default()).expect("tp01");
        assert_ne!(rep.selective_decision.decision, "VERIFIED_PROVENANCE");
        assert!(rep
            .discrepancies
            .iter()
            .any(|d| d.rule_code == "TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH"));
    }
}

#[test]
fn v2_uncalibrated_passive_and_ambiguous_watermark_abstain() {
    let pas = mk(
        "pas-uncal",
        EvidenceClass::PassiveForensicPrediction,
        "passive_localization",
        VerificationStatus::Valid,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        Some(CalibrationInfo {
            is_probabilistic: true,
            calibrated: false,
            score: Some(0.91),
            ece: None,
            empirical_fpr: None,
            threshold_applied: None,
            calibration_method: None,
        }),
        BTreeMap::new(),
    );
    let rep = reconcile_v2(&[pas], &PolicyConfig::default()).expect("pas uncal");
    assert_eq!(rep.selective_decision.decision, "ABSTAIN");
    assert!(rep.selective_decision.abstention_triggered);

    let mut w_attr = BTreeMap::new();
    w_attr.insert("watermark_state".into(), json!("IDENTIFIER_AMBIGUOUS"));
    let wm = mk(
        "wm-amb",
        EvidenceClass::WatermarkOutput,
        "watermark.locator",
        VerificationStatus::Indeterminate,
        TrustStatus::NotApplicable,
        SubjectRegion::whole_asset(),
        None,
        w_attr,
    );
    let rep2 = reconcile_v2(&[wm], &PolicyConfig::default()).expect("wm amb");
    assert_eq!(rep2.selective_decision.decision, "ABSTAIN");
    assert!(rep2
        .selective_decision
        .abstention_reasons
        .contains(&"UNRESOLVED_AMBIGUOUS_WATERMARK_IDENTIFIER".to_string()));
}

proptest! {
    #[test]
    fn proptest_v2_reconcile_is_order_invariant(reverse in proptest::bool::ANY) {
        let mut recs = vec![
            mk("a", EvidenceClass::CryptographicFact, "hb", VerificationStatus::Absent, TrustStatus::NotApplicable, SubjectRegion::whole_asset(), None, BTreeMap::new()),
            mk("b", EvidenceClass::SpatialIntegrityProof, "sp", VerificationStatus::Valid, TrustStatus::NotApplicable, SubjectRegion::whole_asset(), None, BTreeMap::new()),
            mk("c", EvidenceClass::PassiveForensicPrediction, "pas", VerificationStatus::Indeterminate, TrustStatus::NotApplicable, SubjectRegion::whole_asset(), None, BTreeMap::new()),
        ];
        if reverse {
            recs.reverse();
        }
        let r1 = reconcile_v2(&recs, &PolicyConfig::default()).expect("v2");
        recs.reverse();
        let r2 = reconcile_v2(&recs, &PolicyConfig::default()).expect("v2 rev");
        prop_assert_eq!(r1, r2);
    }
}
