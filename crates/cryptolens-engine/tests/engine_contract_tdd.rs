#![allow(clippy::expect_used)]

use cryptolens_engine::{
    discover_native_capabilities, inspect_local_models, inspect_media_contract,
    inspect_trust_policy, render_csv_header, render_csv_row, render_html_report,
    render_human_report, run_creator_signing_workflow, verify_evidence_bundle,
    verify_media_contract, write_evidence_bundle, CancellationToken, CreatorSignRequest,
    EngineError, LocalPemCredential, LocalPemSigningProvider, NullProgressSink, ProgressSink,
    RedactMode, VerifyOptions,
};
use cryptolens_policy::TrustPolicyConfig;
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, CanonicalBounds, ProofMode, SpatialProofBundle,
};
use cryptolens_types::{sha256_prefixed, PolicyConfig};
use cryptolens_video::VideoBoundsConfig;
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

#[test]
fn engine_capabilities_never_claim_unverified_hardware_gpu() {
    let caps = discover_native_capabilities();
    assert!(!caps.is_empty());
    assert!(caps.iter().any(|c| c.actual_provider == "native_cpu"));
    assert!(caps.iter().all(|c| !c.hardware_accelerated_verified));
}

#[test]
fn inspect_rejects_empty_and_unsupported_media_cleanly() {
    let pol = PolicyConfig::default();
    let vbounds = VideoBoundsConfig::default();
    let err_empty =
        inspect_media_contract(b"", Some("png"), &pol, &vbounds).expect_err("empty file must fail");
    assert!(matches!(err_empty, EngineError::UnsupportedMedia(_)));
    assert_eq!(err_empty.exit_code(), 3);

    let err_webp =
        inspect_media_contract(b"RIFF\x00\x00\x00\x00WEBP", Some("webp"), &pol, &vbounds)
            .expect_err("webp must be rejected");
    assert_eq!(err_webp.exit_code(), 3);
}

#[test]
fn verify_cancellation_progress_redaction_and_exports_work() {
    let png = load_pilot_clean_png();
    assert!(png.starts_with(b"\x89PNG"));

    // 1. Cancellation check before execution
    let tok = CancellationToken::new();
    tok.cancel();
    let mut sink = NullProgressSink;
    let err = verify_media_contract(
        &png,
        Some("png"),
        "C:\\Users\\PrivatePerson\\secret_leak.png",
        &VerifyOptions::default(),
        &tok,
        &mut sink,
    )
    .expect_err("cancelled token must abort cleanly");
    assert_eq!(err.exit_code(), 5);

    // 2. Normal verification with progress sink and ShareableDefault redaction
    struct VecSink(Vec<(String, u8)>);
    impl ProgressSink for VecSink {
        fn on_progress(&mut self, stage: &str, percent: u8, _detail: &str) {
            self.0.push((stage.to_string(), percent));
        }
    }
    let mut vs = VecSink(Vec::new());
    let mut rep = verify_media_contract(
        &png,
        Some("png"),
        "C:\\Users\\PrivatePerson\\secret_leak.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut vs,
    )
    .expect("valid pilot png verifies cleanly");
    assert_eq!(rep.schema_version, "cryptolens.audit_report.v1.1");
    assert!(rep.redacted);
    assert_eq!(rep.media.source_label, "secret_leak.png");
    assert!(!rep.media.source_label.contains("PrivatePerson"));
    assert_eq!(
        cryptolens_engine::report::sanitize_source_label(
            "/home/secret/evidence.mp4",
            RedactMode::ShareableDefault
        ),
        "evidence.mp4"
    );
    assert_eq!(rep.temporal_forensics.calibrated_video_score, None);
    assert!(vs.0.iter().any(|(_, p)| *p == 100));

    // 3. HTML & CSV injection sanitization
    rep.media.source_label = "=<script>alert(1)</script>.png".into();
    rep.report_id = "=CMD|'/C calc'!A0".into();
    let html = render_html_report(&rep);
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("https://"));
    let csv_hdr = render_csv_header();
    assert!(csv_hdr.contains("verdict_class"));
    let csv_row = render_csv_row(&rep);
    assert!(csv_row.contains("\"'=CMD"));

    let human = render_human_report(&rep);
    assert!(human.contains("calibrated_video_score=null"));
}

#[test]
fn unsigned_and_signed_evidence_bundles_detect_tampering() {
    let png = load_pilot_clean_png();
    assert!(png.starts_with(b"\x89PNG"));
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify report");

    let tmp_base =
        std::env::temp_dir().join(format!("cryptolens_m10_bundle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_base);
    let unsigned_dir = tmp_base.join("unsigned");
    let man = write_evidence_bundle(&unsigned_dir, &rep, &[], None).expect("write unsigned bundle");
    assert_eq!(man.integrity_mode, "unsigned_hash_manifest");
    assert!(!man.source_media.media_retained);

    let out = verify_evidence_bundle(&unsigned_dir).expect("verify intact bundle");
    assert!(out.all_artifact_hashes_valid);
    assert!(out.report_digest_valid);
    assert!(!out.signature_present);

    // Mutate audit_report.json by 1 byte -> verification must catch digest mismatch
    let rep_file = unsigned_dir.join("audit_report.json");
    let mut raw = std::fs::read(&rep_file).expect("read audit_report.json");
    raw.push(b' ');
    std::fs::write(&rep_file, raw).expect("tamper audit_report.json");
    let tampered = verify_evidence_bundle(&unsigned_dir).expect("run tampered check");
    assert!(!tampered.all_artifact_hashes_valid);
    assert!(!tampered.failures.is_empty());

    // Same-length in-place byte flip on audit_report.html must still be caught purely via SHA-256 mismatch
    let html_file = unsigned_dir.join("audit_report.html");
    let mut html_raw = std::fs::read(&html_file).expect("read audit_report.html");
    html_raw[10] ^= 0x01;
    std::fs::write(&html_file, html_raw).expect("same-len tamper audit_report.html");
    let same_len_tampered = verify_evidence_bundle(&unsigned_dir).expect("same-len tampered check");
    assert!(!same_len_tampered.all_artifact_hashes_valid);
    assert!(same_len_tampered
        .failures
        .iter()
        .any(|f| f.contains("Digest mismatch")));

    // Signed ES256 bundle test with dynamically generated ephemeral P-256 key
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let sk =
        p256::ecdsa::SigningKey::from_slice(&[0x42_u8; 32]).expect("deterministic test scalar");
    let pem = Zeroizing::new(
        sk.to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string(),
    );
    let signed_dir = tmp_base.join("signed");
    let sman =
        write_evidence_bundle(&signed_dir, &rep, &[], Some(&pem)).expect("write signed bundle");
    assert_eq!(sman.integrity_mode, "signed_es256_report_attestation");
    let sout = verify_evidence_bundle(&signed_dir).expect("verify signed bundle");
    assert!(sout.all_artifact_hashes_valid);
    assert!(sout.signature_present);
    assert!(sout.signature_math_valid);
    assert!(sout.trust_scope.contains("REPORT_INTEGRITY_ONLY"));

    let _ = std::fs::remove_dir_all(&tmp_base);
}

#[test]
fn spatial_proof_and_model_lockfile_inspection_work() {
    let png = load_pilot_clean_png();
    assert!(png.starts_with(b"\x89PNG"));
    let canon = canonicalize_image_bytes(&png, Some("png"), &CanonicalBounds::default())
        .expect("canonicalize png");
    let ref_id = sha256_prefixed(&canon.pixels);
    let (comm, leaves) = build_commitment(&canon, &ref_id, 32, 32).expect("build commitment");
    let sp_bundle = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: comm,
        proof_mode: ProofMode::FullAuthenticatedLeaves,
        leaf_hashes: Some(leaves),
        selective_proofs: None,
    };

    let opts = VerifyOptions {
        spatial_proof_bundle: Some(sp_bundle),
        redact_mode: RedactMode::FullLocal,
        ..VerifyOptions::default()
    };
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &opts,
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify spatial");
    assert_eq!(rep.spatial_forensics.status, "executed_no_detection");
    assert_eq!(
        rep.spatial_forensics.cryptographic_tile_status,
        "ALL_TILES_INTACT"
    );

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let lock_path = repo_root.join("models").join("model-lock.json");
    if lock_path.exists() {
        let models = inspect_local_models(&lock_path, &repo_root).expect("inspect model lock");
        assert!(models.iter().any(|m| m.model_id == "trustmark-q-decoder"));
        assert!(models
            .iter()
            .any(|m| m.model_id == "trufor-research-v1" && m.research_only));
    }

    let tp = inspect_trust_policy(
        &TrustPolicyConfig::explicit_user_default(1_765_200_000),
        false,
    );
    assert!(!tp.self_signed_trusted);
    assert!(!tp.allows_network_revocation);
}

#[test]
fn creator_credential_redacts_debug_and_rejects_self_overwrite() {
    let dbg_err = LocalPemCredential::from_pem_inputs(
        b"bad cert".to_vec(),
        Zeroizing::new("secret-stuff".into()),
        None,
        None,
        true,
        "test-signer".into(),
    )
    .expect_err("invalid cert must fail");
    assert_eq!(dbg_err.exit_code(), 1);

    let tmp_file = std::env::temp_dir().join("cryptolens_m10_overwrite_guard.png");
    let _ = std::fs::write(&tmp_file, b"placeholder");
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    let sk =
        p256::ecdsa::SigningKey::from_slice(&[0x42_u8; 32]).expect("deterministic test scalar");
    let key_pem = Zeroizing::new(
        sk.to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string(),
    );
    let spki = sk.verifying_key().to_public_key_der().expect("spki der");
    let cert_doc = pkcs8::Document::try_from(spki.as_bytes()).expect("der doc");
    let cert_pem = cert_doc
        .to_pem("CERTIFICATE", LineEnding::LF)
        .expect("cert pem");
    let cred = LocalPemCredential::from_pem_inputs(
        cert_pem.into_bytes(),
        key_pem,
        None,
        None,
        true,
        "test".into(),
    )
    .expect("valid PKCS#8 + matching SPKI");
    let dbg = format!("{cred:?}");
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    assert!(dbg.contains("[REDACTED]"));
    let provider = LocalPemSigningProvider::new(cred);
    let err = run_creator_signing_workflow(
        &tmp_file,
        &tmp_file,
        None,
        "png",
        &provider,
        &CreatorSignRequest::default(),
    )
    .expect_err("same input/output path must fail");
    assert_eq!(err.exit_code(), 2);
    let _ = std::fs::remove_file(&tmp_file);
}
