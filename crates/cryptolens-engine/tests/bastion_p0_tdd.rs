#![allow(clippy::expect_used)]

use cryptolens_engine::{
    run_creator_signing_workflow, verify_evidence_bundle, verify_evidence_bundle_with_policy,
    verify_media_contract, write_evidence_bundle, BundleVerifyPolicy, CancellationToken,
    CreatorSignRequest, LocalPemCredential, LocalPemSigningProvider, NullProgressSink, RedactMode,
    VerifyOptions,
};
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, CanonicalBounds, SpatialProofBundle,
};
use cryptolens_types::sha256_prefixed;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn load_pilot_clean_png() -> Vec<u8> {
    let img_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("datasets")
        .join("pilot")
        .join("assets")
        .join("src_00_clean.png");
    std::fs::read(&img_path).expect("real pilot clean PNG must exist")
}

fn load_synthetic_mp4() -> Vec<u8> {
    let mp4_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("experiments")
        .join("video-fixtures")
        .join("sample_synthetic_160x120.mp4");
    std::fs::read(&mp4_path).expect("real synthetic MP4 fixture must exist")
}

#[test]
fn p0_empty_and_incomplete_evidence_bundles_must_fail_closed() {
    let tmp = std::env::temp_dir().join(format!("bastion_p0_bundle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let empty_dir = tmp.join("empty_artifacts");
    std::fs::create_dir_all(&empty_dir).expect("mkdir empty");
    let empty_manifest = serde_json::json!({
        "schema_version": "cryptolens.evidence_bundle.v1",
        "bundle_id": "bundle-evil-empty",
        "created_at": "2026-12-15T00:00:00Z",
        "source_media": {
            "asset_id": format!("sha256:{}", "0".repeat(64)),
            "format": "png",
            "file_size_bytes": 100,
            "media_retained": false
        },
        "audit_report_digest": format!("sha256:{}", "a".repeat(64)),
        "artifacts": [],
        "engine": { "product_version": "0.3.0-preview", "model_versions": [] },
        "integrity_mode": "unsigned_hash_manifest",
        "bundle_signature": null,
        "legal_disclaimer": "Synthetic test manifest exceeding minimum twenty character disclaimer."
    });
    std::fs::write(
        empty_dir.join("bundle_manifest.json"),
        serde_json::to_vec_pretty(&empty_manifest).expect("json"),
    )
    .expect("write empty manifest");

    let out_empty = verify_evidence_bundle(&empty_dir).expect("parse empty manifest");
    assert!(
        !out_empty.all_artifact_hashes_valid,
        "Empty artifact array MUST NEVER pass bundle verification"
    );

    // Valid bundle then remove audit_report.html and remove its entry from manifest -> still must fail missing mandatory artifact
    let png = load_pilot_clean_png();
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify report");

    let no_html_dir = tmp.join("missing_html");
    let man = write_evidence_bundle(&no_html_dir, &rep, &[], None).expect("write bundle");
    let mut man_val = serde_json::to_value(&man).expect("man val");
    let filtered: Vec<serde_json::Value> = man_val["artifacts"]
        .as_array()
        .expect("arr")
        .iter()
        .filter(|a| a["relative_path"] != "audit_report.html")
        .cloned()
        .collect();
    man_val["artifacts"] = serde_json::Value::Array(filtered);
    std::fs::write(
        no_html_dir.join("bundle_manifest.json"),
        serde_json::to_vec_pretty(&man_val).expect("json"),
    )
    .expect("write stripped manifest");
    let out_no_html = verify_evidence_bundle(&no_html_dir).expect("verify missing html manifest");
    assert!(
        !out_no_html.all_artifact_hashes_valid,
        "Bundle missing mandatory audit_report.html MUST fail closed"
    );

    // Matching artifacts[0].sha256 with stale audit_report_digest MUST still fail report_digest_valid
    let stale_dir = tmp.join("stale_report_digest");
    let mut sman = write_evidence_bundle(&stale_dir, &rep, &[], None).expect("write stale");
    sman.audit_report_digest = format!("sha256:{}", "b".repeat(64));
    std::fs::write(
        stale_dir.join("bundle_manifest.json"),
        serde_json::to_vec_pretty(&sman).expect("json"),
    )
    .expect("write stale man");
    let stale_out = verify_evidence_bundle(&stale_dir).expect("verify stale digest");
    assert!(!stale_out.report_digest_valid);
    assert!(!stale_out.all_artifact_hashes_valid);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p0_bundle_paths_reject_ads_reserved_names_and_case_collisions() {
    let tmp = std::env::temp_dir().join(format!("bastion_p0_fs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let png = load_pilot_clean_png();
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify report");

    for dangerous in [
        "CON.json",
        "note.txt:ads",
        "C:relative.txt",
        "AUDIT_REPORT.JSON",
    ] {
        let d = tmp.join(format!("bad_{}", dangerous.replace(':', "_")));
        let res = write_evidence_bundle(&d, &rep, &[(dangerous, "extra", b"hello")], None);
        assert!(
            res.is_err(),
            "Dangerous bundle artifact path '{dangerous}' MUST be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p0_detector_execution_statuses_never_conflate_unexecuted_with_missing() {
    let png = load_pilot_clean_png();
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify png");

    assert!(!rep.proactive_watermarks.executed);
    assert_ne!(
        rep.proactive_watermarks.status, "missing",
        "Unexecuted TrustMark decoder MUST NOT report 'missing'"
    );
    assert_eq!(rep.proactive_watermarks.status, "not_executed");
    assert!(!rep.spatial_forensics.executed);
    assert_ne!(
        rep.spatial_forensics.status, "missing",
        "Unrequested spatial proof MUST NOT report 'missing'"
    );
    assert_eq!(rep.spatial_forensics.status, "not_requested");

    let mp4 = load_synthetic_mp4();
    let vrep = verify_media_contract(
        &mp4,
        Some("mp4"),
        "clip.mp4",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify mp4");
    assert!(!vrep.temporal_forensics.executed);
    assert_eq!(vrep.temporal_forensics.status, "not_executed");
    assert_eq!(vrep.temporal_forensics.frame_coverage_ratio, None);
}

#[test]
fn p0_creator_workflow_refuses_existing_destination_and_hardlink_alias() {
    let tmp = std::env::temp_dir().join(format!("bastion_p0_creator_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let src = tmp.join("source.png");
    std::fs::write(&src, load_pilot_clean_png()).expect("write src");

    let existing_dest = tmp.join("already_exists.png");
    std::fs::write(&existing_dest, b"important user data").expect("write existing");

    let sk =
        p256::ecdsa::SigningKey::from_slice(&[0x42_u8; 32]).expect("deterministic test scalar");
    let key_pem = Zeroizing::new(
        sk.to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string(),
    );
    let spki = sk.verifying_key().to_public_key_der().expect("spki der");
    let cert_pem = pkcs8::Document::try_from(spki.as_bytes())
        .expect("der")
        .to_pem("CERTIFICATE", LineEnding::LF)
        .expect("cert pem");

    // Mismatched P-256 key vs certificate SPKI must fail closed immediately
    let other_spki = p256::ecdsa::SigningKey::from_slice(&[0x43_u8; 32])
        .expect("other scalar")
        .verifying_key()
        .to_public_key_der()
        .expect("other spki");
    let mismatch_cert_pem = pkcs8::Document::try_from(other_spki.as_bytes())
        .expect("der")
        .to_pem("CERTIFICATE", LineEnding::LF)
        .expect("other cert");
    assert!(
        LocalPemCredential::from_pem_inputs(
            mismatch_cert_pem.into_bytes(),
            key_pem.clone(),
            None,
            None,
            true,
            "mismatch".into(),
        )
        .is_err(),
        "Mismatched P-256 key and leaf cert SPKI must fail"
    );

    let cred = LocalPemCredential::from_pem_inputs(
        cert_pem.into_bytes(),
        key_pem,
        None,
        None,
        true,
        "test".into(),
    )
    .expect("cred");
    let prov = LocalPemSigningProvider::new(cred);
    let err = run_creator_signing_workflow(
        &src,
        &existing_dest,
        None,
        "png",
        &prov,
        &CreatorSignRequest::default(),
    )
    .expect_err("existing destination must be refused before signing/overwriting");
    assert_eq!(err.exit_code(), 2);
    assert_eq!(
        std::fs::read(&existing_dest).expect("read back"),
        b"important user data"
    );
    assert_eq!(
        sha256_prefixed(&std::fs::read(&src).expect("src")),
        sha256_prefixed(&load_pilot_clean_png())
    );

    let alias = tmp.join("hardlink_alias.png");
    std::fs::hard_link(&src, &alias).expect("create hardlink alias");
    let err_hl = run_creator_signing_workflow(
        &src,
        &alias,
        None,
        "png",
        &prov,
        &CreatorSignRequest::default(),
    )
    .expect_err("hardlink alias of source MUST be rejected");
    assert_eq!(err_hl.exit_code(), 2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p0_bundle_verify_policy_enforces_signature_integrity_mode_and_signer_pinning() {
    let tmp = std::env::temp_dir().join(format!("bastion_p0_policy_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let png = load_pilot_clean_png();
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify report");

    let sk_right =
        p256::ecdsa::SigningKey::from_slice(&[0x31_u8; 32]).expect("deterministic P-256 scalar");
    let pem_right = Zeroizing::new(
        sk_right
            .to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string(),
    );
    let spki_right = sk_right
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("spki pem");

    let sk_wrong = p256::ecdsa::SigningKey::from_slice(&[0x52_u8; 32]).expect("wrong P-256 scalar");
    let spki_wrong = sk_wrong
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("wrong spki pem");

    let signed_dir = tmp.join("signed_bundle");
    write_evidence_bundle(&signed_dir, &rep, &[], Some(&pem_right)).expect("write signed bundle");

    let ok_pol = BundleVerifyPolicy {
        require_signature: true,
        expected_signer_spki_pem: Some(spki_right),
    };
    let ok = verify_evidence_bundle_with_policy(&signed_dir, &ok_pol).expect("verify policy ok");
    assert!(ok.all_artifact_hashes_valid);
    assert!(ok.report_digest_valid);
    assert!(ok.signature_math_valid);
    assert!(ok.policy_satisfied);

    let wrong_pol = BundleVerifyPolicy {
        require_signature: true,
        expected_signer_spki_pem: Some(spki_wrong),
    };
    let bad =
        verify_evidence_bundle_with_policy(&signed_dir, &wrong_pol).expect("verify wrong signer");
    assert!(bad.all_artifact_hashes_valid);
    assert!(bad.signature_math_valid);
    assert!(!bad.policy_satisfied);
    assert_eq!(bad.trust_status, "FAILED_EXPECTED_SIGNER_MISMATCH");

    let unsigned_dir = tmp.join("unsigned_bundle");
    write_evidence_bundle(&unsigned_dir, &rep, &[], None).expect("write unsigned bundle");
    let req_sig_only = BundleVerifyPolicy {
        require_signature: true,
        expected_signer_spki_pem: None,
    };
    let unsig_fail =
        verify_evidence_bundle_with_policy(&unsigned_dir, &req_sig_only).expect("unsigned check");
    assert!(unsig_fail.all_artifact_hashes_valid);
    assert!(!unsig_fail.policy_satisfied);
    assert_eq!(unsig_fail.trust_status, "FAILED_POLICY_SIGNATURE_REQUIRED");

    let bad_mode_dir = tmp.join("bad_mode");
    write_evidence_bundle(&bad_mode_dir, &rep, &[], None).expect("write bad_mode");
    let mut mv: serde_json::Value = serde_json::from_slice(
        &std::fs::read(bad_mode_dir.join("bundle_manifest.json")).expect("read man"),
    )
    .expect("json");
    mv["integrity_mode"] = serde_json::Value::String("signed_es256_report_attestation".into());
    std::fs::write(
        bad_mode_dir.join("bundle_manifest.json"),
        serde_json::to_vec_pretty(&mv).expect("ser"),
    )
    .expect("write man");
    let bad_mode_out = verify_evidence_bundle(&bad_mode_dir).expect("verify bad_mode");
    assert!(!bad_mode_out.all_artifact_hashes_valid);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p0_spatial_mismatch_reports_authenticated_mismatch_not_generic_missing() {
    let png = load_pilot_clean_png();
    let spliced = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("datasets")
            .join("pilot")
            .join("assets")
            .join("src_00_splice.png"),
    )
    .expect("read src_00_splice.png");
    let canon = canonicalize_image_bytes(&png, Some("png"), &CanonicalBounds::default())
        .expect("canonicalize clean png");
    let ref_id = sha256_prefixed(&canon.pixels);
    let (comm, leaves) = build_commitment(&canon, &ref_id, 32, 32).expect("build commitment");
    let opts = VerifyOptions {
        spatial_proof_bundle: Some(SpatialProofBundle {
            schema_version: "cryptolens.spatial_proof.v1".into(),
            commitment: comm,
            proof_mode: cryptolens_spatial::ProofMode::FullAuthenticatedLeaves,
            leaf_hashes: Some(leaves),
            selective_proofs: None,
        }),
        redact_mode: RedactMode::FullLocal,
        ..VerifyOptions::default()
    };
    let rep = verify_media_contract(
        &spliced,
        Some("png"),
        "src_00_splice.png",
        &opts,
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify spatial mismatch");
    assert!(rep.spatial_forensics.executed);
    assert_eq!(rep.spatial_forensics.status, "authenticated_mismatch");
    assert_eq!(
        rep.spatial_forensics.cryptographic_tile_status,
        "SPATIAL_VIOLATION_LOCALIZED"
    );
}
