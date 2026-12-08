#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{
    sign_research_asset, verify_c2pa_asset_bytes, C2paInspectOptions, MediaFormat,
    ResearchSigningInput,
};
use cryptolens_types::PolicyConfig;
use std::path::PathBuf;

fn adv_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("experiments/c2pa-adversarial")
}

fn anchor_pem() -> String {
    std::fs::read_to_string(adv_dir().join("anchors/research_ca_public.crt")).unwrap()
}

fn check_ok(rel: &str, use_anchor: bool, now_epoch: Option<u64>, expected_summary: &str) {
    let bytes = std::fs::read(adv_dir().join("fixtures").join(rel)).unwrap();
    let ext = PathBuf::from(rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(ToString::to_string);
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: if use_anchor { Some(anchor_pem()) } else { None },
        validation_epoch: now_epoch,
        ..C2paInspectOptions::default()
    };
    let out = verify_c2pa_asset_bytes(&bytes, ext.as_deref(), &pol, &tp, &opts).unwrap();
    assert_eq!(
        out.report.primary_summary, expected_summary,
        "fixture={rel}"
    );
}

fn check_err(rel: &str) {
    let bytes = std::fs::read(adv_dir().join("fixtures").join(rel)).unwrap();
    let ext = PathBuf::from(rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(ToString::to_string);
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        ..C2paInspectOptions::default()
    };
    assert!(
        verify_c2pa_asset_bytes(&bytes, ext.as_deref(), &pol, &tp, &opts).is_err(),
        "expected bounded/ingestion failure on {rel}"
    );
}

#[test]
fn adv_01_unsigned_jpg() {
    check_ok("01_unsigned.jpg", true, None, "NO_PROVENANCE");
}
#[test]
fn adv_02_unsigned_png() {
    check_ok("02_unsigned.png", true, None, "NO_PROVENANCE");
}
#[test]
fn adv_03_signed_trusted_jpg() {
    check_ok(
        "03_signed_trusted_research.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_04_signed_trusted_png() {
    check_ok(
        "04_signed_trusted_research.png",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_05_untrusted_rogue_ca() {
    check_ok("05_untrusted_rogue_ca.jpg", true, None, "UNTRUSTED_SIGNER");
}
#[test]
fn adv_06_unknown_ca_omitted_anchor() {
    check_ok(
        "03_signed_trusted_research.jpg",
        false,
        None,
        "UNTRUSTED_SIGNER",
    );
}
#[test]
fn adv_07_expired_cert_no_tsa() {
    check_ok(
        "07_expired_cert_no_tsa.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_08_empty_zero_bytes() {
    check_err("08_empty_zero_bytes.jpg");
}
#[test]
fn adv_09_mismatched_chain_signature() {
    check_ok(
        "09_mismatched_chain_signature.jpg",
        true,
        None,
        "UNTRUSTED_SIGNER",
    );
}
#[test]
fn adv_10_non_ca_intermediate() {
    check_ok("10_non_ca_intermediate.jpg", true, None, "UNTRUSTED_SIGNER");
}
#[test]
fn adv_11_stale_trust_store() {
    check_ok(
        "03_signed_trusted_research.jpg",
        true,
        Some(1_775_200_000),
        "UNTRUSTED_SIGNER",
    );
}
#[test]
fn adv_12_corrupt_x5chain_cert_sig() {
    check_ok(
        "12_corrupt_x5chain_cert_sig.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_13_aia_ocsp_offline_unchecked() {
    check_ok(
        "13_aia_ocsp_offline_unchecked.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_14_below_min_dim_abstains() {
    check_ok("14_below_min_dim_48x48.jpg", true, None, "ABSTAIN");
}
#[test]
fn adv_15_unsigned_alt_png() {
    check_ok("15_unsigned_clean_alt.png", true, None, "NO_PROVENANCE");
}
#[test]
fn adv_16_stripped_manifest_jpg() {
    check_ok("16_stripped_manifest.jpg", true, None, "NO_PROVENANCE");
}
#[test]
fn adv_17_stripped_manifest_png() {
    check_ok("17_stripped_manifest.png", true, None, "NO_PROVENANCE");
}
#[test]
fn adv_18_truncated_jumbf_jpg() {
    check_err("18_truncated_jumbf.jpg");
}
#[test]
fn adv_19_truncated_cabx_png() {
    check_err("19_truncated_cabx.png");
}
#[test]
fn adv_20_malformed_jumbf_jpg() {
    check_ok("20_malformed_jumbf.jpg", true, None, "INVALID_PROVENANCE");
}
#[test]
fn adv_21_malformed_cabx_png() {
    check_ok("21_malformed_cabx.png", true, None, "INVALID_PROVENANCE");
}
#[test]
fn adv_22_modified_cose_signature() {
    check_ok(
        "22_modified_cose_signature.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_23_modified_assertion_bytes() {
    check_ok(
        "23_modified_assertion_bytes.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_24_modified_pixel_bytes_jpg() {
    check_ok(
        "24_modified_pixel_bytes.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_25_modified_pixel_bytes_png() {
    check_ok(
        "25_modified_pixel_bytes.png",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_26_trailing_after_eoi_jpg() {
    check_err("26_trailing_after_eoi.jpg");
}
#[test]
fn adv_27_transplanted_manifest_jpg() {
    check_ok(
        "27_transplanted_manifest.jpg",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_28_transplanted_manifest_png() {
    check_ok(
        "28_transplanted_manifest.png",
        true,
        None,
        "INVALID_PROVENANCE",
    );
}
#[test]
fn adv_29_corrupted_parent_manifest() {
    check_ok(
        "29_corrupted_parent_manifest.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_30_declared_synthetic_jpg() {
    check_ok(
        "30_declared_synthetic.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_31_declared_synthetic_png() {
    check_ok(
        "31_declared_synthetic.png",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_32_declared_composite_jpg() {
    check_ok(
        "32_declared_composite.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_33_authorized_edit_1hop() {
    check_ok(
        "33_authorized_edit_1hop.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_34_authorized_edit_2hop() {
    check_ok(
        "34_authorized_edit_2hop.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_35_unsigned_parent_ingredient() {
    check_ok(
        "35_unsigned_parent_ingredient.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_36_corrupt_jpeg_magic() {
    check_err("36_corrupt_jpeg_magic.jpg");
}
#[test]
fn adv_37_custom_unknown_assertion() {
    check_ok(
        "37_custom_unknown_assertion.jpg",
        true,
        None,
        "VERIFIED_PROVENANCE",
    );
}
#[test]
fn adv_38_unsupported_webp() {
    check_err("38_unsupported_webp.webp");
}
#[test]
fn adv_39_remote_manifest_blocked() {
    check_ok("39_remote_manifest_ref.jpg", true, None, "ABSTAIN");
}
#[test]
fn adv_40_extension_mismatch_png_as_jpg() {
    check_err("40_png_bytes_named_jpg.jpg");
}
#[test]
fn adv_41_ihdr_pixel_bomb() {
    check_err("41_ihdr_pixel_bomb.png");
}
#[test]
fn adv_42_excessive_cabx_length() {
    check_err("42_excessive_cabx_length.png");
}

#[test]
fn multihop_lineage_and_unsupported_signing_bytes_checked() {
    let bytes = std::fs::read(adv_dir().join("fixtures/34_authorized_edit_2hop.jpg")).unwrap();
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem()),
        ..C2paInspectOptions::default()
    };
    let out = verify_c2pa_asset_bytes(&bytes, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert_eq!(out.provenance_graph.nodes.len(), 3);
    assert_eq!(out.provenance_graph.edges.len(), 2);
    assert!(out
        .trust_assessment
        .as_ref()
        .is_some_and(|t| !t.production_trusted));

    // Confirm empty bytes fail signing cleanly
    assert!(sign_research_asset(&ResearchSigningInput {
        source_bytes: b"",
        format: MediaFormat::Jpeg,
        claim_generator: "CRYPTOLENS",
        digital_source_type_uri: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        cert_chain_pem: b"",
        private_key_pem: b"",
        parent_ingredient: None,
    })
    .is_err());
}
