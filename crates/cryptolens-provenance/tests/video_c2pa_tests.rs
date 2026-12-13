use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{verify_video_c2pa_bytes, C2paInspectOptions};
use cryptolens_types::{ExecutionMode, PolicyConfig, TrustStatus};
use cryptolens_video::{VideoBoundsConfig, VideoSupportStatus};
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("experiments")
        .join("video-fixtures")
}

fn load_fixture(name: &str) -> Vec<u8> {
    let p = fixtures_dir().join(name);
    std::fs::read(&p).unwrap_or_else(|e| unreachable!("missing fixture {p:?}: {e}"))
}

#[test]
fn unsigned_mp4_is_partially_verified_and_not_marked_tampered() {
    let mp4 = load_fixture("sample_synthetic_160x120.mp4");
    let policy = PolicyConfig::default();
    let trust = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions::default();
    let Ok(out) = verify_video_c2pa_bytes(
        &mp4,
        Some("mp4"),
        &policy,
        &trust,
        &opts,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("unsigned inspect");
    };
    assert_eq!(out.support_status, VideoSupportStatus::PartiallyVerified);
    assert!(!out.bmff_hard_binding_present);
    assert_eq!(out.metadata.width, Some(160));
    assert_eq!(out.metadata.height, Some(120));
    let Some(c2pa) = out.c2pa else {
        unreachable!("c2pa output missing");
    };
    assert!(!c2pa.manifest_present);
    assert_eq!(c2pa.report.axes.content_integrity, "NO_HARD_BINDING");
}

#[test]
fn signed_edited_untrusted_and_tampered_mp4_fixtures_verify_cleanly() {
    let ca_bytes = load_fixture("sample_signed_video_public_ca.crt");
    let ca_pem = String::from_utf8(ca_bytes).unwrap_or_else(|e| unreachable!("utf8 ca: {e}"));
    let signed = load_fixture("sample_signed_research_160x120.mp4");
    let edited = load_fixture("sample_edited_parent_160x120.mp4");

    let policy = PolicyConfig::default();
    let trust_ok = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts_ok = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: Some(ca_pem),
        ..C2paInspectOptions::default()
    };

    let Ok(res) = verify_video_c2pa_bytes(
        &signed,
        Some("mp4"),
        &policy,
        &trust_ok,
        &opts_ok,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("verify signed mp4");
    };
    assert_eq!(res.support_status, VideoSupportStatus::SuccessfullyVerified);
    assert!(res.bmff_hard_binding_present);
    assert!(res.bmff_hard_binding_valid);
    assert!(res.claim_signature_valid);
    assert!(res.claimed_actions.iter().any(|a| a == "c2pa.created"));
    assert!(res.metadata.has_c2pa_uuid);

    // 2-hop parent ingredient fixture
    let Ok(edit_res) = verify_video_c2pa_bytes(
        &edited,
        Some("mp4"),
        &policy,
        &trust_ok,
        &opts_ok,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("verify edited mp4");
    };
    assert_eq!(
        edit_res.support_status,
        VideoSupportStatus::SuccessfullyVerified
    );
    assert!(edit_res.claimed_actions.iter().any(|a| a == "c2pa.edited"));
    assert_eq!(edit_res.ingredient_count, 1);

    // Without explicit anchor, cert must be untrusted (never SuccessfullyVerified)
    let trust_strict = TrustPolicyConfig::explicit_user_default(1_765_200_000);
    let opts_no_anchor = C2paInspectOptions::default();
    let Ok(untrusted) = verify_video_c2pa_bytes(
        &signed,
        Some("mp4"),
        &policy,
        &trust_strict,
        &opts_no_anchor,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("verify untrusted signer");
    };
    assert_eq!(
        untrusted.support_status,
        VideoSupportStatus::PartiallyVerified
    );
    assert_eq!(untrusted.trust_status, Some(TrustStatus::Untrusted));

    // Flip byte inside mdat -> breaks BMFF hash binding
    let mut tampered = signed.clone();
    let Some(mdat_pos) = tampered.windows(4).rposition(|w| w == b"mdat") else {
        unreachable!("mdat atom missing");
    };
    tampered[mdat_pos + 16] ^= 0xFF;
    let Ok(tam_res) = verify_video_c2pa_bytes(
        &tampered,
        Some("mp4"),
        &policy,
        &trust_ok,
        &opts_ok,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("tampered verify");
    };
    assert_eq!(
        tam_res.support_status,
        VideoSupportStatus::PartiallyVerified
    );
    assert!(!tam_res.bmff_hard_binding_valid);
    let Some(tam_c2pa) = tam_res.c2pa else {
        unreachable!("tam c2pa missing");
    };
    assert!(tam_c2pa
        .failure_codes
        .iter()
        .any(|c| c.contains("bmffHash.mismatch") || c.contains("boxesHash.mismatch")));

    // Corrupt COSE claim signature (`c2cs` box inside JUMBF uuid) -> must never verify
    let mut broken_uuid = signed;
    let Some(sig_pos) = broken_uuid.windows(4).rposition(|w| w == b"c2cs") else {
        unreachable!("c2cs signature box missing");
    };
    let flip_idx = (sig_pos + 24).min(broken_uuid.len() - 1);
    broken_uuid[flip_idx] ^= 0xFF;
    let Ok(brk_res) = verify_video_c2pa_bytes(
        &broken_uuid,
        Some("mp4"),
        &policy,
        &trust_ok,
        &opts_ok,
        &VideoBoundsConfig::default(),
    ) else {
        unreachable!("corrupt manifest should fail closed without Err");
    };
    assert_ne!(
        brk_res.support_status,
        VideoSupportStatus::SuccessfullyVerified
    );
}
