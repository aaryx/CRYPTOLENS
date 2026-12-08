#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{
    inspect_media_bytes, map_validation_code, verify_c2pa_asset_bytes, C2paInspectOptions,
    MediaFormat,
};
use cryptolens_types::{
    CryptolensError, EvidenceClass, ExecutionMode, PolicyConfig, TrustStatus, VerificationStatus,
};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn ingestion_rejects_empty_unknown_truncated_and_pixel_bomb_safely() {
    let pol = PolicyConfig::default();

    // Empty file
    assert!(matches!(
        inspect_media_bytes(&[], None, &pol),
        Err(CryptolensError::BoundsViolation {
            code: "FAILED_FILE_SIZE_BOUNDS",
            ..
        })
    ));

    // Unsupported format (TIFF/WebP/RIFF or plain text)
    assert!(matches!(
        inspect_media_bytes(b"RIFF\x00\x00\x00\x00WEBP", Some("webp"), &pol),
        Err(CryptolensError::UnsupportedFormat(_))
    ));

    // Extension spoofing: PNG bytes named .jpg -> rejected explicitly or magic enforced cleanly
    let png_path = repo_root().join("experiments/c2pa-feasibility/fixtures/02_unsigned.png");
    let png_bytes = std::fs::read(png_path).unwrap();
    assert!(matches!(
        inspect_media_bytes(&png_bytes, Some("jpg"), &pol),
        Err(CryptolensError::MalformedMedia {
            code: "FAILED_EXTENSION_CONTENT_MISMATCH",
            ..
        })
    ));

    // Pixel bomb PNG (100,000 x 100,000 IHDR)
    let bomb_path =
        repo_root().join("experiments/c2pa-feasibility/fixtures/13_ihdr_pixel_bomb.png");
    let bomb_bytes = std::fs::read(bomb_path).unwrap();
    assert!(matches!(
        inspect_media_bytes(&bomb_bytes, Some("png"), &pol),
        Err(CryptolensError::BoundsViolation {
            code: "FAILED_DECOMPRESSION_PIXEL_BOMB",
            ..
        })
    ));

    // Truncated PNG header
    assert!(matches!(
        inspect_media_bytes(&png_bytes[..16], Some("png"), &pol),
        Err(CryptolensError::MalformedMedia { .. })
    ));

    // Valid PNG succeeds with exact SHA-256 bound to analyzed bytes
    let ingested = inspect_media_bytes(&png_bytes, Some("png"), &pol).unwrap();
    assert_eq!(ingested.format, MediaFormat::Png);
    assert!(ingested.asset_id.starts_with("sha256:"));
}

#[test]
fn unknown_validation_code_never_silently_passes() {
    let mapped_info = map_validation_code("com.vendor.future.unknownCode", false);
    assert_eq!(
        mapped_info.normalized_status,
        VerificationStatus::Unsupported
    );
    assert!(!mapped_info.is_known_code);

    let mapped_fail = map_validation_code("com.vendor.future.unknownFail", true);
    assert_eq!(mapped_fail.normalized_status, VerificationStatus::Invalid);
    assert!(!mapped_fail.is_known_code);
}

#[test]
fn verifies_real_c2pa_fixtures_separating_math_and_trust() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: None,
        allowed_ekus: vec!["1.3.6.1.5.5.7.3.4".to_string()],
        max_graph_depth: 8,
        max_graph_nodes: 64,
        sidecar_manifest_bytes: None,
        validation_epoch: None,
    };

    // 01_unsigned.jpg -> NO_PROVENANCE, never INVALID_PROVENANCE
    let unsigned =
        std::fs::read(repo_root().join("experiments/c2pa-feasibility/fixtures/01_unsigned.jpg"))
            .unwrap();
    let res_unsigned = verify_c2pa_asset_bytes(&unsigned, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_eq!(res_unsigned.report.primary_summary, "NO_PROVENANCE");
    assert!(!res_unsigned.manifest_present);

    // 05_modified_signed.jpg -> INVALID_PROVENANCE even though signature math over claim passes
    let modified = std::fs::read(
        repo_root().join("experiments/c2pa-feasibility/fixtures/05_modified_signed.jpg"),
    )
    .unwrap();
    let res_mod = verify_c2pa_asset_bytes(&modified, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_eq!(res_mod.report.primary_summary, "INVALID_PROVENANCE");
    assert!(res_mod
        .failure_codes
        .iter()
        .any(|c| c.contains("dataHash.mismatch")));

    // 09_valid_sig_untrusted_signer.jpg -> UNTRUSTED_SIGNER (never VERIFIED_PROVENANCE)
    let untrusted = std::fs::read(
        repo_root().join("experiments/c2pa-feasibility/fixtures/09_valid_sig_untrusted_signer.jpg"),
    )
    .unwrap();
    let res_untr = verify_c2pa_asset_bytes(&untrusted, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_eq!(res_untr.report.primary_summary, "UNTRUSTED_SIGNER");
    assert_eq!(
        res_untr.report.axes.content_integrity,
        "HARD_BINDING_INTACT"
    );
    assert!(res_untr.observations.iter().any(|r| r.evidence_class
        == EvidenceClass::TrustPolicyObservation
        && r.trust_status == TrustStatus::Untrusted));

    // 11_authorized_edit_history.jpg -> Graph contains parentOf ingredient without network access
    let edited = std::fs::read(
        repo_root().join("experiments/c2pa-feasibility/fixtures/11_authorized_edit_history.jpg"),
    )
    .unwrap();
    let res_edit = verify_c2pa_asset_bytes(&edited, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert!(!res_edit.provenance_graph.edges.is_empty());
}
