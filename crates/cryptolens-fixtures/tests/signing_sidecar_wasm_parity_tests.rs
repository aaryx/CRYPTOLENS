#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::{
    evaluate_trust_assessment, RevocationStatus, TimestampStatus, TrustInputs, TrustPolicyConfig,
    TrustProfile,
};
use cryptolens_provenance::{
    inspect_media_bytes, sign_research_asset, verify_c2pa_asset_bytes, C2paInspectOptions,
    MediaFormat, ResearchSigningInput,
};
use cryptolens_types::{CryptolensError, PolicyConfig, TrustStatus};
use std::path::PathBuf;
use std::process::Command;

fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn adv_fixtures_dir() -> PathBuf {
    root_dir().join("experiments/c2pa-adversarial/fixtures")
}

fn anchor_pem() -> String {
    std::fs::read_to_string(
        root_dir().join("experiments/c2pa-adversarial/anchors/research_ca_public.crt"),
    )
    .unwrap()
}

#[test]
fn wasm_probe_browser_results_match_native_verification_exactly() {
    let probe_path = root_dir().join("experiments/wasm-c2pa-probe/wasm_probe_results.json");
    let raw = std::fs::read_to_string(&probe_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let browser = parsed["browser_results"].as_object().unwrap();

    let mapping = [
        ("signed_trusted", "03_signed_trusted_research.jpg"),
        ("modified_asset", "24_modified_pixel_bytes.jpg"),
        ("untrusted_signer", "05_untrusted_rogue_ca.jpg"),
        ("unsigned_asset", "01_unsigned.jpg"),
    ];

    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        ..C2paInspectOptions::default()
    };

    for (key, filename) in mapping {
        let wasm_case = &browser[key];
        let bytes = std::fs::read(adv_fixtures_dir().join(filename)).unwrap();
        let native = verify_c2pa_asset_bytes(&bytes, Some("jpg"), &pol, &tp, &opts).unwrap();

        assert_eq!(
            native.report.primary_summary,
            wasm_case["primary_summary"].as_str().unwrap(),
            "primary_summary mismatch for WASM case {key}"
        );
        assert_eq!(
            native.report.axes.signer_trust,
            wasm_case["signer_trust"].as_str().unwrap(),
            "signer_trust mismatch for WASM case {key}"
        );
        assert_eq!(
            native.asset_id,
            wasm_case["asset_id"].as_str().unwrap(),
            "asset_id mismatch for WASM case {key}"
        );
        let wasm_codes: Vec<String> = wasm_case["failure_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            native.failure_codes, wasm_codes,
            "failure_codes mismatch for WASM case {key}"
        );
    }
}

#[test]
fn corrupt_sidecar_bytes_never_produce_verified_provenance() {
    let bytes = std::fs::read(adv_fixtures_dir().join("01_unsigned.jpg")).unwrap();
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        sidecar_manifest_bytes: Some(b"not-a-valid-c2pa-jumbf-stream-payload".to_vec()),
        ..C2paInspectOptions::default()
    };
    let out = verify_c2pa_asset_bytes(&bytes, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_ne!(out.report.primary_summary, "VERIFIED_PROVENANCE");
}

#[test]
fn sign_research_asset_rejects_malformed_inputs_and_invalid_keys() {
    // 1. Empty PNG input fails cleanly
    assert!(sign_research_asset(&ResearchSigningInput {
        source_bytes: b"",
        format: MediaFormat::Png,
        claim_generator: "CRYPTOLENS",
        digital_source_type_uri: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        cert_chain_pem: b"not-a-cert",
        private_key_pem: b"not-a-key",
        parent_ingredient: None,
    })
    .is_err());

    // 2. Valid unsigned JPEG with garbage PEM private key fails closed without mutating input
    let jpg = std::fs::read(adv_fixtures_dir().join("01_unsigned.jpg")).unwrap();
    let cert_bytes = anchor_pem().into_bytes();
    assert!(sign_research_asset(&ResearchSigningInput {
        source_bytes: &jpg,
        format: MediaFormat::Jpeg,
        claim_generator: "CRYPTOLENS",
        digital_source_type_uri: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        cert_chain_pem: &cert_bytes,
        private_key_pem: b"-----BEGIN PRIVATE KEY-----\nINVALID\n-----END PRIVATE KEY-----\n",
        parent_ingredient: None,
    })
    .is_err());

    // 3. Valid unsigned PNG with empty cert/key fails closed
    let png = std::fs::read(adv_fixtures_dir().join("02_unsigned.png")).unwrap();
    assert!(sign_research_asset(&ResearchSigningInput {
        source_bytes: &png,
        format: MediaFormat::Png,
        claim_generator: "CRYPTOLENS",
        digital_source_type_uri: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        cert_chain_pem: b"",
        private_key_pem: b"",
        parent_ingredient: None,
    })
    .is_err());
}

#[test]
fn cli_binary_verify_reconcile_and_missing_input_error_paths() {
    let exe = root_dir().join("target/release/cryptolens-fixtures.exe");
    if !exe.exists() {
        return;
    }

    // Verify subcommand outputs parseable schema-shaped JSON
    let out = Command::new(&exe)
        .args([
            "verify",
            "--input",
            adv_fixtures_dir()
                .join("03_signed_trusted_research.jpg")
                .to_str()
                .unwrap(),
            "--anchors",
            root_dir()
                .join("experiments/c2pa-adversarial/anchors/research_ca_public.crt")
                .to_str()
                .unwrap(),
            "--now-epoch",
            "1765200000",
            "--research-profile",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["report"]["primary_summary"], "VERIFIED_PROVENANCE");
    assert_eq!(parsed["trust_assessment"]["production_trusted"], false);

    // Reconcile valid 1-record JSON cleanly
    let env = cryptolens_types::ExecutionEnvironment::new(
        cryptolens_types::ExecutionMode::OfflineStrict,
        false,
        "rust-0.2.0",
    )
    .unwrap();
    let rec_obj = cryptolens_types::EvidenceRecord::builder()
        .evidence_id("cli-rec-1")
        .evidence_source("c2pa-rs")
        .evidence_class(cryptolens_types::EvidenceClass::CryptographicFact)
        .claim_type("c2pa.hard_binding")
        .asset_id(format!("sha256:{}", "a".repeat(64)))
        .subject_region(cryptolens_types::SubjectRegion::whole_asset())
        .verification_status(cryptolens_types::VerificationStatus::Absent)
        .trust_status(TrustStatus::NotApplicable)
        .observed_at("2026-12-08T12:00:00Z")
        .algorithm_version("0.92.5")
        .policy_version("1.0.0")
        .execution_environment(env)
        .limitations(vec!["No manifest attached.".into()])
        .build()
        .unwrap();
    let tmp = std::env::temp_dir().join("cryptolens_m02_valid_ev.json");
    std::fs::write(&tmp, serde_json::to_string(&vec![rec_obj]).unwrap()).unwrap();
    let rec = Command::new(&exe)
        .args(["reconcile-json", "--input", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        rec.status.success(),
        "reconcile-json failed: {}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_json: serde_json::Value = serde_json::from_slice(&rec.stdout).unwrap();
    assert_eq!(rec_json["primary_summary"], "NO_PROVENANCE");

    // Empty evidence list fails closed
    let empty_tmp = std::env::temp_dir().join("cryptolens_m02_empty_ev.json");
    std::fs::write(&empty_tmp, "[]").unwrap();
    let empty_rec = Command::new(&exe)
        .args(["reconcile-json", "--input", empty_tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&empty_tmp);
    assert!(!empty_rec.status.success());

    // Missing --input flag fails with non-zero exit code
    let bad = Command::new(&exe).args(["verify"]).output().unwrap();
    assert!(!bad.status.success());
}

#[test]
fn trust_policy_digest_tracks_all_policy_sensitivity_fields() {
    let base = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    let base_digest = base.compute_digest();
    assert_eq!(base_digest, base.policy_digest_sha256);

    let mut age_changed = base.clone();
    age_changed.max_trust_list_age_days = 14;
    assert_ne!(age_changed.compute_digest(), base_digest);

    let mut eku_changed = base.clone();
    eku_changed.allowed_ekus.pop();
    assert_ne!(eku_changed.compute_digest(), base_digest);

    let research = TrustPolicyConfig::research_only_default(1_765_200_000);
    assert_ne!(research.compute_digest(), base_digest);
}

#[test]
fn trust_policy_tsa_rescue_and_expiry_rules() {
    let mut cfg = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    cfg.profile = TrustProfile::StandardAligned;
    let runtime = PolicyConfig::default();

    // Expired cert WITH trusted TSA timestamp succeeds
    let rescued = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("anchor-1".into()),
            within_validity_period: false,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::VerifiedTrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_200_000),
            now_epoch: 1_765_300_000,
        },
        &cfg,
        &runtime,
    );
    assert_eq!(rescued.resolved_trust_status, TrustStatus::TrustedVerified);
    assert!(rescued.production_trusted);

    // Expired cert WITH untrusted TSA timestamp fails closed to Expired
    let rejected = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("anchor-1".into()),
            within_validity_period: false,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: false,
            timestamp_status: TimestampStatus::Untrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_200_000),
            now_epoch: 1_765_300_000,
        },
        &cfg,
        &runtime,
    );
    assert_eq!(rejected.resolved_trust_status, TrustStatus::Expired);
    assert!(!rejected.production_trusted);
}

#[test]
fn trust_policy_stale_trust_bundle_never_returns_trusted() {
    let mut cfg = TrustPolicyConfig::explicit_user_default(1_700_000_000);
    cfg.profile = TrustProfile::StandardAligned;
    cfg.max_trust_list_age_days = 7;
    let runtime = PolicyConfig::default();

    let out = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("anchor-stale".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::VerifiedTrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_700_000_000),
            now_epoch: 1_700_000_000 + 8 * 86_400,
        },
        &cfg,
        &runtime,
    );
    assert!(out.trust_list_stale);
    assert_eq!(out.resolved_trust_status, TrustStatus::Unknown);
    assert!(!out.production_trusted);
}

#[test]
fn trust_policy_validation_enforces_schema_eku_and_age_bounds() {
    let base = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    assert!(base.validate().is_ok());

    let mut bad_schema = base.clone();
    bad_schema.schema_version = "wrong".into();
    assert!(bad_schema.validate().is_err());

    let mut empty_ver = base.clone();
    empty_ver.trust_policy_version = "   ".into();
    assert!(empty_ver.validate().is_err());

    let mut empty_ekus = base.clone();
    empty_ekus.allowed_ekus.clear();
    assert!(empty_ekus.validate().is_err());

    let mut zero_age = base.clone();
    zero_age.max_trust_list_age_days = 0;
    assert!(zero_age.validate().is_err());

    let mut huge_age = base.clone();
    huge_age.max_trust_list_age_days = 366;
    assert!(huge_age.validate().is_err());

    let mut self_signed = base;
    self_signed.allow_self_signed = true;
    assert!(self_signed.validate().is_err());
}

#[test]
fn ingestion_rejects_png_without_iend_and_unrecognized_extension() {
    let pol = PolicyConfig::default();

    // Valid PNG truncated before IEND
    let png = std::fs::read(adv_fixtures_dir().join("02_unsigned.png")).unwrap();
    let without_iend = &png[..png.len() - 12];
    assert!(matches!(
        inspect_media_bytes(without_iend, Some("png"), &pol),
        Err(CryptolensError::MalformedMedia { .. })
    ));

    // Valid JPEG supplied with unsupported extension fails closed
    let jpg = std::fs::read(adv_fixtures_dir().join("01_unsigned.jpg")).unwrap();
    assert!(matches!(
        inspect_media_bytes(&jpg, Some("tiff"), &pol),
        Err(CryptolensError::UnsupportedFormat(_))
    ));
}

#[test]
fn ingestion_rejects_jpeg_excessive_dimension_sof0_and_truncated_app11() {
    let pol = PolicyConfig::default();

    // Minimal SOI + SOF0 claiming height=25000, width=25000 (> max_total_pixels) + EOI
    let sof0_bomb: Vec<u8> = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // len=11
        0x08, // precision
        0x61, 0xA8, // height = 25000
        0x61, 0xA8, // width = 25000
        0x01, 0x01, 0x11, 0x00, // components
        0xFF, 0xD9, // EOI
    ];
    assert!(matches!(
        inspect_media_bytes(&sof0_bomb, Some("jpg"), &pol),
        Err(CryptolensError::BoundsViolation {
            code: "FAILED_DECOMPRESSION_PIXEL_BOMB",
            ..
        })
    ));

    // SOI + APP11 segment claiming length 5000 when buffer has 10 bytes
    let trunc_app11: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xEB, 0x13, 0x88, 0x00, 0x00];
    assert!(matches!(
        inspect_media_bytes(&trunc_app11, Some("jpg"), &pol),
        Err(CryptolensError::MalformedMedia { .. })
    ));
}

#[test]
fn policy_config_validation_rejects_extreme_bounds() {
    let bad_bytes = PolicyConfig {
        max_file_bytes: 512,
        ..PolicyConfig::default()
    };
    assert!(bad_bytes.validate().is_err());

    let bad_dim = PolicyConfig {
        min_image_dimension_px: 4,
        ..PolicyConfig::default()
    };
    assert!(bad_dim.validate().is_err());

    let avg_enabled = PolicyConfig {
        forbid_scalar_averaging: false,
        ..PolicyConfig::default()
    };
    assert!(avg_enabled.validate().is_err());
}

#[test]
fn provenance_signing_roundtrip_validation_with_research_profile_policy() {
    // Verify two research-signed assets produce deterministic canonical hashes without drift
    let signed_jpg =
        std::fs::read(adv_fixtures_dir().join("03_signed_trusted_research.jpg")).unwrap();
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        ..C2paInspectOptions::default()
    };
    let a = verify_c2pa_asset_bytes(&signed_jpg, Some("jpg"), &pol, &tp, &opts).unwrap();
    let b = verify_c2pa_asset_bytes(&signed_jpg, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_eq!(a.asset_id, b.asset_id);
    assert_eq!(
        cryptolens_types::canonical_json_string(&a.report).unwrap(),
        cryptolens_types::canonical_json_string(&b.report).unwrap()
    );

    // Explicitly verify recursive canonical key sorting even with serde_json/preserve_order enabled in workspace
    let unsorted = serde_json::json!({
        "z_outer": 1,
        "a_outer": {
            "zeta": 9,
            "alpha": 2
        }
    });
    let out = cryptolens_types::canonical_json_string(&unsorted).unwrap();
    assert_eq!(out, r#"{"a_outer":{"alpha":2,"zeta":9},"z_outer":1}"#);
}

#[test]
fn trust_policy_revoked_and_missing_eku_fail_closed() {
    let mut cfg = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    cfg.profile = TrustProfile::StandardAligned;
    let runtime = PolicyConfig::default();

    let revoked = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("anchor-1".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: true,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::VerifiedTrusted,
            revocation_status: RevocationStatus::Revoked,
            trust_list_issued_epoch: Some(1_765_200_000),
            now_epoch: 1_765_200_100,
        },
        &cfg,
        &runtime,
    );
    assert_eq!(revoked.resolved_trust_status, TrustStatus::Revoked);
    assert!(!revoked.production_trusted);

    let bad_eku = evaluate_trust_assessment(
        &TrustInputs {
            signature_math_valid: true,
            path_valid_to_anchor: true,
            anchor_id: Some("anchor-1".into()),
            within_validity_period: true,
            key_usage_valid: true,
            eku_valid: false,
            has_trusted_signing_time: true,
            timestamp_status: TimestampStatus::VerifiedTrusted,
            revocation_status: RevocationStatus::NotRevokedStapled,
            trust_list_issued_epoch: Some(1_765_200_000),
            now_epoch: 1_765_200_100,
        },
        &cfg,
        &runtime,
    );
    assert_eq!(bad_eku.resolved_trust_status, TrustStatus::Untrusted);
    assert!(!bad_eku.production_trusted);
}

#[test]
fn png_research_signed_and_modified_fixtures_preserve_format_and_bounds() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        ..C2paInspectOptions::default()
    };

    let signed_png =
        std::fs::read(adv_fixtures_dir().join("04_signed_trusted_research.png")).unwrap();
    let res_ok = verify_c2pa_asset_bytes(&signed_png, Some("png"), &pol, &tp, &opts).unwrap();
    assert_eq!(res_ok.format, MediaFormat::Png);
    assert_eq!(res_ok.report.primary_summary, "VERIFIED_PROVENANCE");
    assert_eq!(
        res_ok
            .trust_assessment
            .as_ref()
            .map(|t| t.production_trusted),
        Some(false)
    );

    let mod_png = std::fs::read(adv_fixtures_dir().join("25_modified_pixel_bytes.png")).unwrap();
    let res_mod = verify_c2pa_asset_bytes(&mod_png, Some("png"), &pol, &tp, &opts).unwrap();
    assert_eq!(res_mod.report.primary_summary, "INVALID_PROVENANCE");
    assert!(res_mod
        .failure_codes
        .iter()
        .any(|c| c.contains("dataHash.mismatch")));
}
