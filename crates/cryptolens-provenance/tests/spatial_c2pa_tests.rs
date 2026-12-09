#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{
    extract_signed_spatial_assertion, verify_candidate_against_c2pa_reference, C2paInspectOptions,
    MediaFormat,
};
use cryptolens_spatial::{
    canonicalize_image_bytes, render_spatial_map_png, CanonicalBounds, RegionState,
    SpatialProofBundle,
};
use cryptolens_types::PolicyConfig;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sign_exp_dir() -> PathBuf {
    repo_root().join("experiments/spatial-signing")
}

fn opts_with_anchor(epoch: u64) -> (TrustPolicyConfig, C2paInspectOptions) {
    let pem =
        std::fs::read_to_string(sign_exp_dir().join("spatial_research_ca_public.crt")).unwrap();
    let tp = TrustPolicyConfig::research_only_default(epoch);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(pem),
        validation_epoch: Some(epoch),
        ..C2paInspectOptions::default()
    };
    (tp, opts)
}

#[test]
fn c2pa_spatial_assertion_intact_tampered_sidecar_and_untrusted_scenarios() {
    let fix = sign_exp_dir().join("fixtures");
    let ref_bytes = std::fs::read(fix.join("ref_signed_spatial.png")).unwrap();
    let cand_tampered = std::fs::read(fix.join("cand_tampered_tile_0_0.png")).unwrap();
    let untrusted_ref = std::fs::read(fix.join("ref_untrusted_spatial.png")).unwrap();
    let unrelated_proof: SpatialProofBundle = serde_json::from_str(
        &std::fs::read_to_string(fix.join("unrelated_sidecar.proof.json")).unwrap(),
    )
    .unwrap();

    // Current system validation epoch matching signed fixture certificate window (2026-12-09)
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pol = PolicyConfig::default();
    let bounds = CanonicalBounds::default();
    let (tp, opts) = opts_with_anchor(epoch);

    // 1. Extract spatial assertion directly from signed PNG
    let extracted = extract_signed_spatial_assertion(&ref_bytes, MediaFormat::Png, &opts)
        .unwrap()
        .expect("signed PNG must contain org.cryptolens.spatial.commitment.v1");
    assert_eq!(extracted.commitment.tile_w, 32);
    assert_eq!(extracted.commitment.tree_size, 16);

    // 2. Intact self check
    let intact = verify_candidate_against_c2pa_reference(
        &ref_bytes,
        Some("png"),
        &ref_bytes,
        Some("png"),
        None,
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        intact.combined_report.primary_summary,
        "VERIFIED_PROVENANCE"
    );
    assert_eq!(
        intact.combined_report.axes.spatial_proof,
        "ALL_TILES_INTACT"
    );

    // 3. Unsigned tampered candidate vs trusted signed reference -> separates candidate NO_PROVENANCE from reference valid & spatial mismatch
    let tampered = verify_candidate_against_c2pa_reference(
        &cand_tampered,
        Some("png"),
        &ref_bytes,
        Some("png"),
        None,
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        tampered.candidate_c2pa.report.primary_summary,
        "NO_PROVENANCE"
    );
    assert_eq!(
        tampered.reference_c2pa.report.primary_summary,
        "VERIFIED_PROVENANCE"
    );
    assert_eq!(
        tampered.combined_report.primary_summary,
        "SPATIAL_INTEGRITY_VIOLATION"
    );
    let smap = tampered.spatial_map.as_ref().unwrap();
    assert_eq!(smap.mismatched_coords, vec![[0, 0]]);
    let png_vis = render_spatial_map_png(smap, 8).unwrap();
    assert!(png_vis.starts_with(b"\x89PNG\r\n\x1a\n"));

    // 4. Sidecar substitution rejected explicitly -> PROOF_MISSING_OR_MALFORMED
    let substituted = verify_candidate_against_c2pa_reference(
        &cand_tampered,
        Some("png"),
        &ref_bytes,
        Some("png"),
        Some(&unrelated_proof),
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert!(substituted.spatial_map.is_none());
    assert_eq!(
        substituted.combined_report.axes.spatial_proof,
        "PROOF_MISSING_OR_MALFORMED"
    );

    // 5. Untrusted reference signer never achieves trusted clean summary (INV-SP-06)
    let untrusted = verify_candidate_against_c2pa_reference(
        &std::fs::read(fix.join("ref_source.png")).unwrap(),
        Some("png"),
        &untrusted_ref,
        Some("png"),
        None,
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        untrusted.combined_report.primary_summary,
        "UNTRUSTED_SIGNER"
    );
    assert!(untrusted
        .combined_report
        .limitations
        .iter()
        .any(|l| l.contains("INV-SP-06")));

    // 6. Selective partial proof keeps UNKNOWN_REGION & surfaces partial limitation cleanly
    let sel_bundle: SpatialProofBundle = serde_json::from_str(
        &std::fs::read_to_string(fix.join("selective_partial.proof.json")).unwrap(),
    )
    .unwrap();
    let cand_canon = canonicalize_image_bytes(&cand_tampered, Some("png"), &bounds).unwrap();
    let sel_map = cryptolens_spatial::verify_spatial_proof(&cand_canon, &sel_bundle).unwrap();
    assert_eq!(
        sel_map.tile_states["0,0"],
        RegionState::VerifiedReferenceMismatch
    );
    assert_eq!(sel_map.tile_states["2,2"], RegionState::VerifiedUnchanged);
    assert_eq!(sel_map.tile_states["1,1"], RegionState::UnknownRegion);
    let sel_c2pa = verify_candidate_against_c2pa_reference(
        &cand_tampered,
        Some("png"),
        &ref_bytes,
        Some("png"),
        Some(&sel_bundle),
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert!(sel_c2pa
        .combined_report
        .limitations
        .iter()
        .any(|l| l.contains("INV-SP-03")));
}

#[test]
fn corrupted_signed_reference_binding_rejects_spatial_proof_evaluation() {
    let fix = sign_exp_dir().join("fixtures");
    let src_bytes = std::fs::read(fix.join("ref_source.png")).unwrap();
    let mut broken_ref = std::fs::read(fix.join("ref_signed_spatial.png")).unwrap();
    // Flip a byte near the tail of IDAT/image payload so C2PA c2pa.hash.data hard binding fails
    let len = broken_ref.len();
    broken_ref[len - 25] ^= 0xFF;

    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (tp, opts) = opts_with_anchor(epoch);
    let out = verify_candidate_against_c2pa_reference(
        &src_bytes,
        Some("png"),
        &broken_ref,
        Some("png"),
        None,
        &PolicyConfig::default(),
        &tp,
        &opts,
        &CanonicalBounds::default(),
    )
    .unwrap();
    assert_eq!(
        out.reference_c2pa.report.axes.provenance_status,
        "INVALID_BINDING"
    );
    assert!(out.spatial_map.is_none());
    assert!(out
        .combined_report
        .observations
        .iter()
        .any(|o| o.evidence_id == "spatial-reference-invalid"));
}

#[test]
fn unrelated_selective_sidecar_and_digest_tampered_full_sidecar_both_rejected() {
    let fix = sign_exp_dir().join("fixtures");
    let ref_bytes = std::fs::read(fix.join("ref_signed_spatial.png")).unwrap();
    let cand_bytes = std::fs::read(fix.join("ref_source.png")).unwrap();
    let unrelated_full: SpatialProofBundle = serde_json::from_str(
        &std::fs::read_to_string(fix.join("unrelated_sidecar.proof.json")).unwrap(),
    )
    .unwrap();

    // Turn unrelated FullAuthenticatedLeaves into SelectiveAuthenticatedProofs so proof_bundle_digest_sha256 does not apply
    let mut unrelated_comm = unrelated_full.commitment.clone();
    unrelated_comm.merkle_root = format!("sha256:{}", "9".repeat(64));
    let unrelated_sel = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: unrelated_comm,
        proof_mode: cryptolens_spatial::ProofMode::SelectiveAuthenticatedProofs,
        leaf_hashes: None,
        selective_proofs: Some(vec![]),
    };

    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (tp, opts) = opts_with_anchor(epoch);
    let pol = PolicyConfig::default();
    let bounds = CanonicalBounds::default();

    let res_sel = verify_candidate_against_c2pa_reference(
        &cand_bytes,
        Some("png"),
        &ref_bytes,
        Some("png"),
        Some(&unrelated_sel),
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert!(res_sel.spatial_map.is_none());
    assert!(res_sel
        .combined_report
        .observations
        .iter()
        .any(|o| o.evidence_id == "spatial-sidecar-substitution"));

    // Matching commitment header + FullAuthenticatedLeaves with tampered leaf hash -> rejected via proof_bundle_digest_sha256
    let extracted = extract_signed_spatial_assertion(&ref_bytes, MediaFormat::Png, &opts)
        .unwrap()
        .unwrap();
    let mut tampered_full = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: extracted.commitment.clone(),
        proof_mode: cryptolens_spatial::ProofMode::FullAuthenticatedLeaves,
        leaf_hashes: extracted.embedded_leaf_hashes.clone(),
        selective_proofs: None,
    };
    if let Some(ref mut leaves) = tampered_full.leaf_hashes {
        leaves[0] = format!("sha256:{}", "0".repeat(64));
    }
    let res_digest = verify_candidate_against_c2pa_reference(
        &cand_bytes,
        Some("png"),
        &ref_bytes,
        Some("png"),
        Some(&tampered_full),
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert!(res_digest.spatial_map.is_none());
    assert!(res_digest
        .combined_report
        .observations
        .iter()
        .any(|o| o.evidence_id == "spatial-sidecar-substitution"));
}
