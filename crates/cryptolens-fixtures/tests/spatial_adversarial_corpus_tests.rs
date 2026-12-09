#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{verify_candidate_against_c2pa_reference, C2paInspectOptions};
use cryptolens_spatial::{
    canonicalize_image_bytes, verify_spatial_proof, CanonicalBounds, RegionState,
    SpatialProofBundle,
};
use cryptolens_types::PolicyConfig;
use std::path::PathBuf;

fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn adv_dir() -> PathBuf {
    root_dir().join("experiments/spatial-adversarial")
}

fn verify_file_ok(cand_rel: &str, proof_rel: &str) -> cryptolens_spatial::SpatialVerificationMap {
    let fdir = adv_dir().join("fixtures");
    let bytes = std::fs::read(fdir.join(cand_rel)).unwrap();
    let ext = PathBuf::from(cand_rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    let canon =
        canonicalize_image_bytes(&bytes, ext.as_deref(), &CanonicalBounds::default()).unwrap();
    let bundle: SpatialProofBundle =
        serde_json::from_str(&std::fs::read_to_string(fdir.join(proof_rel)).unwrap()).unwrap();
    verify_spatial_proof(&canon, &bundle).unwrap()
}

fn assert_file_err(cand_rel: &str, proof_rel: &str) {
    let fdir = adv_dir().join("fixtures");
    let bytes = std::fs::read(fdir.join(cand_rel)).unwrap();
    let ext = PathBuf::from(cand_rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    let canon_res = canonicalize_image_bytes(&bytes, ext.as_deref(), &CanonicalBounds::default());
    if let Ok(canon) = canon_res {
        let bundle: SpatialProofBundle =
            serde_json::from_str(&std::fs::read_to_string(fdir.join(proof_rel)).unwrap()).unwrap();
        assert!(verify_spatial_proof(&canon, &bundle).is_err());
    }
}

#[test]
fn sp01_intact_control() {
    assert!(verify_file_ok("sp01_intact.png", "proof_a_full.json")
        .mismatched_coords
        .is_empty());
}
#[test]
fn sp02_single_pixel_lsb() {
    assert_eq!(
        verify_file_ok("sp02_1px.png", "proof_a_full.json").mismatched_coords,
        vec![[0, 0]]
    );
}
#[test]
fn sp03_single_tile_patch() {
    assert_eq!(
        verify_file_ok("sp03_tile12.png", "proof_a_full.json").mismatched_coords,
        vec![[1, 2]]
    );
}
#[test]
fn sp04_multi_tile_edit() {
    assert_eq!(
        verify_file_ok("sp04_multi.png", "proof_a_full.json").mismatched_coords,
        vec![[0, 0], [3, 3]]
    );
}
#[test]
fn sp05_boundary_straddle() {
    assert_eq!(
        verify_file_ok("sp05_straddle.png", "proof_a_full.json").mismatched_coords,
        vec![[0, 0], [0, 1], [1, 0], [1, 1]]
    );
}
#[test]
fn sp06_object_insertion() {
    assert_eq!(
        verify_file_ok("sp06_insert.png", "proof_a_full.json").mismatched_coords,
        vec![[2, 2]]
    );
}
#[test]
fn sp07_object_removal() {
    assert_eq!(
        verify_file_ok("sp07_remove.png", "proof_a_full.json").mismatched_coords,
        vec![[1, 1]]
    );
}
#[test]
fn sp08_copy_move_clone() {
    assert_eq!(
        verify_file_ok("sp08_copymove.png", "proof_a_full.json").mismatched_coords,
        vec![[2, 2]]
    );
}
#[test]
fn sp09_cross_image_splice() {
    assert_eq!(
        verify_file_ok("sp09_splice.png", "proof_a_full.json").mismatched_coords,
        vec![[0, 2]]
    );
}
#[test]
fn sp10_local_recolor() {
    assert_eq!(
        verify_file_ok("sp10_recolor.png", "proof_a_full.json").mismatched_coords,
        vec![[3, 0]]
    );
}
#[test]
fn sp11_global_recolor() {
    assert_eq!(
        verify_file_ok("sp11_global_tint.png", "proof_a_full.json").mismatching_tile_count,
        16
    );
}
#[test]
fn sp12_alpha_channel_mod() {
    assert_eq!(
        verify_file_ok("sp12_alpha.png", "proof_a_full.json").mismatched_coords,
        vec![[0, 3]]
    );
}
#[test]
fn sp13_benign_png_meta_rezip() {
    assert_eq!(
        verify_file_ok("sp13_meta_rezip.png", "proof_a_full.json").mismatching_tile_count,
        0
    );
}
#[test]
fn sp14_rot90_orientation() {
    assert!(verify_file_ok("sp14_rot90.png", "proof_a_full.json").mismatching_tile_count > 0);
}
#[test]
fn sp15_rectangular_edge_intact() {
    assert_eq!(
        verify_file_ok("src_c_97x73.png", "proof_rect_full.json").mismatching_tile_count,
        0
    );
}
#[test]
fn sp16_jpeg_q95_profile_mismatch() {
    assert!(!verify_file_ok("sp16_jpg95.jpg", "proof_a_full.json").geometry_compatible);
}
#[test]
fn sp17_jpeg_q60_profile_mismatch() {
    assert!(!verify_file_ok("sp17_jpg60.jpg", "proof_a_full.json").geometry_compatible);
}
#[test]
fn sp18_resized_incompatible() {
    assert!(!verify_file_ok("sp18_resize.png", "proof_a_full.json").geometry_compatible);
}
#[test]
fn sp19_cropped_1px_incompatible() {
    assert!(!verify_file_ok("sp19_crop1px.png", "proof_a_full.json").geometry_compatible);
}
#[test]
fn sp20_center_crop_incompatible() {
    assert!(!verify_file_ok("sp20_centercrop.png", "proof_a_full.json").geometry_compatible);
}
#[test]
fn sp21_apng_rejected() {
    assert_file_err("sp21_apng.png", "proof_a_full.json");
}
#[test]
fn sp22_webp_rejected() {
    assert_file_err("sp22_unsupported.webp", "proof_a_full.json");
}
#[test]
fn sp23_ihdr_pixel_bomb() {
    assert_file_err("sp23_bomb.png", "proof_a_full.json");
}
#[test]
fn sp24_ext_mismatch() {
    assert_file_err("sp24_mismatch.jpg", "proof_a_full.json");
}
#[test]
fn sp25_truncated_png() {
    assert_file_err("sp25_trunc.png", "proof_a_full.json");
}
#[test]
fn sp26_below_min_dim() {
    assert_file_err("sp26_tiny.png", "proof_a_full.json");
}
#[test]
fn sp27_root_only_broken() {
    let m = verify_file_ok("sp02_1px.png", "proof_a_root.json");
    assert!(m.root_only_broken_unlocalizable && m.mismatched_coords.is_empty());
}
#[test]
fn sp28_wrong_root_full_leaves() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-28_proof.json").invalid_proof_count,
        16
    );
}
#[test]
fn sp29_wrong_leaf_selective() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-29_proof.json").invalid_proof_count,
        1
    );
}
#[test]
fn sp30_wrong_coord_selective() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-30_proof.json").invalid_proof_count,
        1
    );
}
#[test]
fn sp31_wrong_ref_id_binding() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-31_proof.json").mismatching_tile_count,
        16
    );
}
#[test]
fn sp32_modified_commitment_dims() {
    assert!(!verify_file_ok("src_a_128x128.png", "SP-32_proof.json").geometry_compatible);
}
#[test]
fn sp33_reordered_full_leaves() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-33_proof.json").invalid_proof_count,
        16
    );
}
#[test]
fn sp34_missing_leaf_hashes() {
    assert_file_err("src_a_128x128.png", "SP-34_proof.json");
}
#[test]
fn sp35_partial_selective_14_unknown() {
    let m = verify_file_ok("sp02_1px.png", "SP-35_proof.json");
    assert_eq!(m.unknown_tile_count, 14);
    assert_eq!(m.tile_states["2,2"], RegionState::UnknownRegion);
    assert_eq!(m.mismatched_coords, vec![[0, 0]]);
}
#[test]
fn sp36_duplicate_coord_rejected() {
    assert_file_err("src_a_128x128.png", "SP-36_proof.json");
}
#[test]
fn sp37_truncated_audit_path() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-37_proof.json").invalid_proof_count,
        1
    );
}
#[test]
fn sp38_flipped_sibling_side() {
    assert_eq!(
        verify_file_ok("src_a_128x128.png", "SP-38_proof.json").invalid_proof_count,
        1
    );
}
#[test]
fn sp39_oversized_path_33_rejected() {
    assert_file_err("src_a_128x128.png", "SP-39_proof.json");
}
#[test]
fn sp40_excessive_tree_size() {
    assert_file_err("src_a_128x128.png", "SP-40_proof.json");
}
#[test]
fn sp41_oob_selective_coord() {
    assert_file_err("src_a_128x128.png", "SP-41_proof.json");
}

#[test]
fn sp42_sp43_sp44_c2pa_spatial_adversarial_cases() {
    let fdir = adv_dir().join("fixtures");
    let ca_pem = std::fs::read_to_string(adv_dir().join("spatial_adv_ca_public.crt")).unwrap();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pol = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(epoch);
    let opts = C2paInspectOptions {
        trust_anchors_pem: Some(ca_pem),
        validation_epoch: Some(epoch),
        ..C2paInspectOptions::default()
    };
    let bounds = CanonicalBounds::default();

    let cand02 = std::fs::read(fdir.join("sp02_1px.png")).unwrap();
    let ref_signed = std::fs::read(fdir.join("signed_ref_a.png")).unwrap();
    let proof_b: SpatialProofBundle =
        serde_json::from_str(&std::fs::read_to_string(fdir.join("sp42_unrelated_b.json")).unwrap())
            .unwrap();
    let sp42 = verify_candidate_against_c2pa_reference(
        &cand02,
        Some("png"),
        &ref_signed,
        Some("png"),
        Some(&proof_b),
        &pol,
        &tp,
        &opts,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        sp42.combined_report.axes.spatial_proof,
        "PROOF_MISSING_OR_MALFORMED"
    );

    let src_a = std::fs::read(fdir.join("src_a_128x128.png")).unwrap();
    let untrusted_ref = std::fs::read(fdir.join("untrusted_ref_a.png")).unwrap();
    let sp43 = verify_candidate_against_c2pa_reference(
        &src_a,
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
    assert_eq!(sp43.combined_report.primary_summary, "UNTRUSTED_SIGNER");

    let sp44 = verify_candidate_against_c2pa_reference(
        &untrusted_ref,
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
    assert_eq!(sp44.combined_report.primary_summary, "UNTRUSTED_SIGNER");
}
