#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{
    inspect_media_bytes, map_validation_code, sign_research_asset, verify_c2pa_asset_bytes,
    C2paInspectOptions, MediaFormat, ResearchSigningInput,
};
use cryptolens_types::{
    CryptolensError, EvidenceClass, ExecutionMode, PolicyConfig, TrustStatus, VerificationStatus,
};
use proptest::prelude::*;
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
fn deterministic_validation_code_mapping_covers_all_c2pa_families() {
    let expectations = [
        (
            "claimSignature.validated",
            false,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Valid,
            None,
        ),
        (
            "claimSignature.mismatch",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            Some(TrustStatus::Untrusted),
        ),
        (
            "assertion.dataHash.match",
            false,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Valid,
            None,
        ),
        (
            "assertion.dataHash.mismatch",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "assertion.bmffHash.mismatch",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "assertion.boxesHash.mismatch",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "assertion.hashedURI.mismatch",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "claim.malformed",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Failed,
            Some(TrustStatus::NotApplicable),
        ),
        (
            "signingCredential.trusted",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Valid,
            Some(TrustStatus::TrustedVerified),
        ),
        (
            "signingCredential.untrusted",
            true,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Invalid,
            Some(TrustStatus::Untrusted),
        ),
        (
            "signingCredential.ocsp.revoked",
            true,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Invalid,
            Some(TrustStatus::Revoked),
        ),
        (
            "signingCredential.ocsp.skipped",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Indeterminate,
            Some(TrustStatus::TrustedOfflineUnchecked),
        ),
        (
            "signingCredential.ocsp.inaccessible",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Indeterminate,
            Some(TrustStatus::TrustedOfflineUnchecked),
        ),
        (
            "signingCredential.expired",
            true,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Invalid,
            Some(TrustStatus::Expired),
        ),
        (
            "timeStamp.trusted",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Valid,
            None,
        ),
        (
            "timeStamp.mismatch",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "timeStamp.untrusted",
            false,
            EvidenceClass::TrustPolicyObservation,
            VerificationStatus::Invalid,
            None,
        ),
        (
            "algorithm.unsupported",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Unsupported,
            Some(TrustStatus::NotApplicable),
        ),
        (
            "manifest.inaccessible",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Unavailable,
            Some(TrustStatus::NotApplicable),
        ),
        (
            "ingredient.manifest.validated",
            false,
            EvidenceClass::SignerAssertion,
            VerificationStatus::Valid,
            None,
        ),
        (
            "ingredient.unknownProvenance",
            false,
            EvidenceClass::SignerAssertion,
            VerificationStatus::Indeterminate,
            None,
        ),
        (
            "com.unknown.future.success",
            false,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Unsupported,
            Some(TrustStatus::Unknown),
        ),
        (
            "com.unknown.future.error",
            true,
            EvidenceClass::CryptographicFact,
            VerificationStatus::Invalid,
            Some(TrustStatus::Unknown),
        ),
    ];

    for (code, fail_bucket, exp_cls, exp_vs, exp_ts) in expectations {
        let m = map_validation_code(code, fail_bucket);
        assert_eq!(m.evidence_class, exp_cls, "code={code}");
        assert_eq!(m.normalized_status, exp_vs, "code={code}");
        assert_eq!(m.implied_trust, exp_ts, "code={code}");
    }
}

#[test]
fn verify_rejects_online_mode_under_offline_strict_policy() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OnlineAuthorized,
        ..C2paInspectOptions::default()
    };
    // Empty bytes would trigger BoundsViolation unless policy mode check runs first
    let err = verify_c2pa_asset_bytes(&[], Some("jpg"), &pol, &tp, &opts).unwrap_err();
    assert!(matches!(err, CryptolensError::PolicyViolation(_)));
}

#[test]
fn ingestion_catches_crafted_integer_overflow_and_corrupt_jpeg_headers() {
    let pol = PolicyConfig::default();
    // JPEG missing SOF dimensions
    let no_sof = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9];
    assert!(matches!(
        inspect_media_bytes(&no_sof, Some("jpg"), &pol),
        Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            ..
        })
    ));

    // JPEG invalid segment length < 2
    let bad_seg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0xFF, 0xD9];
    assert!(matches!(
        inspect_media_bytes(&bad_seg, Some("jpg"), &pol),
        Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            ..
        })
    ));

    // PNG missing IEND chunk
    let mut no_iend = Vec::from(&b"\x89PNG\r\n\x1a\n"[..]);
    no_iend.extend_from_slice(&13u32.to_be_bytes());
    no_iend.extend_from_slice(b"IHDR");
    no_iend.extend_from_slice(&100u32.to_be_bytes());
    no_iend.extend_from_slice(&100u32.to_be_bytes());
    no_iend.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        inspect_media_bytes(&no_iend, Some("png"), &pol),
        Err(CryptolensError::MalformedMedia {
            code: "FAILED_TRUNCATED_CONTAINER",
            ..
        })
    ));
}

#[test]
fn graph_traversal_truncation_limit_enforced_safely() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let edited = std::fs::read(
        repo_root().join("experiments/c2pa-feasibility/fixtures/11_authorized_edit_history.jpg"),
    )
    .unwrap();
    let opts = C2paInspectOptions {
        max_graph_depth: 0,
        max_graph_nodes: 64,
        ..C2paInspectOptions::default()
    };
    let out = verify_c2pa_asset_bytes(&edited, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert!(out.provenance_graph.truncated);
    assert!(out.provenance_graph.nodes.len() <= 1);

    let opts_nodes = C2paInspectOptions {
        max_graph_depth: 8,
        max_graph_nodes: 1,
        ..C2paInspectOptions::default()
    };
    let out_nodes = verify_c2pa_asset_bytes(&edited, Some("jpg"), &pol, &tp, &opts_nodes).unwrap();
    assert!(out_nodes.provenance_graph.truncated);
    assert_eq!(out_nodes.provenance_graph.nodes.len(), 1);
}

#[test]
fn ingestion_catches_excessive_png_metadata_chunk_size_specifically() {
    let pol = PolicyConfig::default();
    let mut big_cabx = Vec::from(&b"\x89PNG\r\n\x1a\n"[..]);
    // Valid IHDR
    big_cabx.extend_from_slice(&13u32.to_be_bytes());
    big_cabx.extend_from_slice(b"IHDR");
    big_cabx.extend_from_slice(&128u32.to_be_bytes());
    big_cabx.extend_from_slice(&128u32.to_be_bytes());
    big_cabx.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    // Oversized caBX (> 16 MiB)
    big_cabx.extend_from_slice(&(20 * 1024 * 1024u32).to_be_bytes());
    big_cabx.extend_from_slice(b"caBX");
    let err = inspect_media_bytes(&big_cabx, Some("png"), &pol).unwrap_err();
    assert!(matches!(
        err,
        CryptolensError::BoundsViolation {
            code: "FAILED_EXCESSIVE_METADATA_SIZE",
            ..
        }
    ));
}

#[test]
fn deterministic_parser_and_adapter_mutation_fuzz_1000_cases_never_panic() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions::default();

    let seeds = [
        std::fs::read(
            repo_root()
                .join("experiments/c2pa-feasibility/fixtures/03_signed_research_trusted.jpg"),
        )
        .unwrap(),
        std::fs::read(repo_root().join("experiments/c2pa-feasibility/fixtures/02_unsigned.png"))
            .unwrap(),
    ];

    let mut state: u64 = 0x5EED_CAFE_BEEF_1234;
    let mut mutations_run = 0usize;
    let mut accepted_clean = 0usize;

    for i in 0..1000usize {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let base = &seeds[i % seeds.len()];
        let mut mutated = base.clone();
        let mode = (state >> 16) % 4;
        match mode {
            0 => {
                // Random byte flip
                let idx = (state as usize) % mutated.len();
                mutated[idx] ^= ((state >> 8) as u8) | 1;
            }
            1 => {
                // Random prefix truncation
                let cut = ((state as usize) % (mutated.len().saturating_sub(1))).max(1);
                mutated.truncate(cut);
            }
            2 => {
                // Chunk / segment header overwrite
                if mutated.len() > 36 {
                    let pos = ((state as usize) % (mutated.len() - 32)).max(8);
                    mutated[pos] = 0x7F;
                    mutated[pos + 1] = 0xFF;
                    mutated[pos + 2] = 0xFF;
                }
            }
            _ => {
                // Zeroed trailing tail
                let tail = mutated.len().saturating_sub(16);
                for b in &mut mutated[tail..] {
                    *b = 0;
                }
            }
        }
        if let Ok(out) = verify_c2pa_asset_bytes(&mutated, None, &pol, &tp, &opts) {
            if out.report.primary_summary == "VERIFIED_PROVENANCE" {
                accepted_clean += 1;
            }
        }
        mutations_run += 1;
    }

    assert_eq!(mutations_run, 1000);
    // Invariant: mutating real assets with untrusted anchors can NEVER yield VERIFIED_PROVENANCE
    assert_eq!(accepted_clean, 0);
}

#[test]
fn signing_rejects_empty_or_invalid_keys_without_panicking() {
    let src =
        std::fs::read(repo_root().join("experiments/c2pa-feasibility/fixtures/01_unsigned.jpg"))
            .unwrap();
    let res = sign_research_asset(&ResearchSigningInput {
        source_bytes: &src,
        format: MediaFormat::Jpeg,
        claim_generator: "TEST",
        digital_source_type_uri: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        cert_chain_pem: b"not-a-cert",
        private_key_pem: b"not-a-key",
        parent_ingredient: None,
    });
    assert!(matches!(res, Err(CryptolensError::C2paError(_))));
}

#[test]
fn corrupted_ingredient_history_failure_is_surfaced_without_silently_hiding_behind_outer_sig() {
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let anchor_pem = std::fs::read_to_string(
        repo_root().join("experiments/c2pa-adversarial/anchors/research_ca_public.crt"),
    )
    .unwrap();
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(anchor_pem),
        ..C2paInspectOptions::default()
    };
    let path =
        repo_root().join("experiments/c2pa-adversarial/fixtures/29_corrupted_parent_manifest.jpg");
    let bytes = std::fs::read(path).unwrap();
    let out = verify_c2pa_asset_bytes(&bytes, Some("jpg"), &pol, &tp, &opts).unwrap();
    assert!(out.provenance_graph.edges.iter().any(|e| e
        .validation_notes
        .iter()
        .any(|n| n.contains("dataHash.mismatch"))));
    assert!(out
        .warnings
        .iter()
        .any(|w| w.contains("Ancestor ingredient recorded historical validation failure")));
    assert!(out
        .observations
        .iter()
        .any(|r| r.evidence_id == "c2pa-ingredient-history-failure"
            && r.verification_status == VerificationStatus::Invalid));
    assert_eq!(out.report.primary_summary, "VERIFIED_PROVENANCE");
    assert!(out
        .report
        .decision_trace
        .iter()
        .any(|t| t.contains("c2pa.ingredient_history_validation")));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_arbitrary_bytes_never_panic_ingestion_or_c2pa_adapter(data in prop::collection::vec(any::<u8>(), 0..2048)) {
        let pol = PolicyConfig::default();
        let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
        let opts = C2paInspectOptions::default();
        let _ = inspect_media_bytes(&data, None, &pol);
        let _ = verify_c2pa_asset_bytes(&data, None, &pol, &tp, &opts);
    }

    #[test]
    fn proptest_random_validation_code_never_silently_becomes_valid(code in "[a-zA-Z0-9_.]{1,40}", fail_bucket in any::<bool>()) {
        let m = map_validation_code(&code, fail_bucket);
        if !m.is_known_code {
            prop_assert_ne!(m.normalized_status, VerificationStatus::Valid);
        }
    }
}
