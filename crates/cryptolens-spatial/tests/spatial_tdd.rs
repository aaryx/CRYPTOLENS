#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, generate_selective_proofs, verify_spatial_proof,
    CanonicalBounds, CanonicalImage, PixelFormat, ProofMode, ProofStep, RegionState, SiblingSide,
    SpatialProofBundle, PROFILE_PNG_LOSSLESS_V1, SPATIAL_PROTOCOL_VERSION,
};
use cryptolens_types::sha256_prefixed;
use image::{ImageFormat, RgbaImage};
use proptest::prelude::*;
use std::io::Cursor;

fn synth_rgba(w: u32, h: u32, seed: u8) -> CanonicalImage {
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            pixels.push((x as u8).wrapping_add(seed));
            pixels.push((y as u8).wrapping_mul(3).wrapping_add(seed));
            pixels.push((x ^ y) as u8);
            pixels.push(255);
        }
    }
    let digest = sha256_prefixed(&pixels);
    CanonicalImage {
        profile_id: PROFILE_PNG_LOSSLESS_V1.to_string(),
        width: w,
        height: h,
        pixel_format: PixelFormat::Rgba8,
        pixels,
        icc_present: false,
        exif_orientation_baked: 1,
        input_sha256: digest,
    }
}

fn encode_png(w: u32, h: u32, pixels: &[u8]) -> Vec<u8> {
    let img = RgbaImage::from_raw(w, h, pixels.to_vec()).unwrap();
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .unwrap();
    out
}

#[test]
fn tdd_rectangular_edge_tiles_odd_counts_and_single_tile() {
    // 65x37 with 16x16 tiles -> 5 cols x 3 rows = 15 tiles (odd leaf count, unpadded edge tiles)
    let img = synth_rgba(65, 37, 7);
    let (comm, leaves) = build_commitment(&img, &img.input_sha256, 16, 16).unwrap();
    assert_eq!(comm.schema_version, "cryptolens.spatial_commitment.v1");
    assert_eq!(comm.protocol_version, SPATIAL_PROTOCOL_VERSION);
    assert_eq!(comm.cols, 5);
    assert_eq!(comm.rows, 3);
    assert_eq!(comm.tree_size, 15);
    assert_eq!(leaves.len(), 15);

    // Single-tile image 17x19 with tile 32x32 -> tree_size == 1
    let (single_comm, single_leaves) =
        build_commitment(&synth_rgba(17, 19, 1), &img.input_sha256, 32, 32).unwrap();
    assert_eq!(single_comm.tree_size, 1);
    assert_eq!(single_comm.merkle_root, single_leaves[0]);
}

#[test]
fn tdd_alpha_and_hidden_rgb_under_zero_alpha_are_detected() {
    let mut base = synth_rgba(64, 64, 11);
    let (comm, leaves) = build_commitment(&base, &base.input_sha256, 32, 32).unwrap();
    let bundle = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: comm,
        proof_mode: ProofMode::FullAuthenticatedLeaves,
        leaf_hashes: Some(leaves),
        selective_proofs: None,
    };

    // Change alpha 255 -> 0 while keeping RGB intact in tile (1, 1) -> coordinate (40, 40)
    base.pixels[((40 * 64 + 40) * 4) + 3] = 0;
    let map1 = verify_spatial_proof(&base, &bundle).unwrap();
    assert_eq!(map1.mismatched_coords, vec![[1, 1]]);

    // Flip hidden R channel while alpha == 0 -> still detected!
    base.pixels[(40 * 64 + 40) * 4] ^= 0x01;
    let map2 = verify_spatial_proof(&base, &bundle).unwrap();
    assert_eq!(map2.mismatched_coords, vec![[1, 1]]);
}

#[test]
fn tdd_root_only_never_localizes_and_broken_proof_never_claims_mismatch() {
    let ref_img = synth_rgba(64, 64, 5);
    let (comm, _) = build_commitment(&ref_img, &ref_img.input_sha256, 32, 32).unwrap();

    // Mutate pixel (0,0) in candidate
    let mut cand = ref_img.clone();
    cand.pixels[0] ^= 0xFF;

    // 1. ROOT_ONLY MUST report root_only_broken_unlocalizable and empty mismatched_coords!
    let root_bundle = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: comm,
        proof_mode: ProofMode::RootOnly,
        leaf_hashes: None,
        selective_proofs: None,
    };
    let root_map = verify_spatial_proof(&cand, &root_bundle).unwrap();
    assert!(root_map.root_only_broken_unlocalizable);
    assert!(root_map.mismatched_coords.is_empty());

    // 2. SELECTIVE_AUTHENTICATED_PROOFS: valid proof on (0,0) -> MISMATCH; corrupted proof on (1,1) -> INVALID_PROOF; unqueried (0,1),(1,0) -> UNKNOWN_REGION
    let mut sel_bundle =
        generate_selective_proofs(&ref_img, &ref_img.input_sha256, 32, 32, &[[0, 0], [1, 1]])
            .unwrap();
    let sel_list = sel_bundle.selective_proofs.as_mut().unwrap();
    sel_list[1].audit_path[0].sibling_hash = sha256_prefixed(b"tampered-sibling");

    let sel_map = verify_spatial_proof(&cand, &sel_bundle).unwrap();
    assert_eq!(
        sel_map.tile_states["0,0"],
        RegionState::VerifiedReferenceMismatch
    );
    assert_eq!(sel_map.tile_states["1,1"], RegionState::InvalidProof);
    assert_eq!(sel_map.tile_states["0,1"], RegionState::UnknownRegion);
    assert_eq!(sel_map.tile_states["1,0"], RegionState::UnknownRegion);
    assert_eq!(sel_map.mismatched_coords, vec![[0, 0]]);
}

#[test]
fn tdd_rejects_duplicate_selective_coords_oversized_path_apng_and_bounds() {
    let ref_img = synth_rgba(32, 32, 3);
    let mut sel =
        generate_selective_proofs(&ref_img, &ref_img.input_sha256, 16, 16, &[[0, 0]]).unwrap();
    let dup = sel.selective_proofs.as_ref().unwrap()[0].clone();
    sel.selective_proofs.as_mut().unwrap().push(dup);
    assert!(verify_spatial_proof(&ref_img, &sel).is_err());

    let mut huge_path =
        generate_selective_proofs(&ref_img, &ref_img.input_sha256, 16, 16, &[[0, 0]]).unwrap();
    huge_path.selective_proofs.as_mut().unwrap()[0]
        .audit_path
        .extend((0..33).map(|_| ProofStep {
            side: SiblingSide::R,
            sibling_hash: sha256_prefixed(b"x"),
        }));
    assert!(verify_spatial_proof(&ref_img, &huge_path).is_err());

    // Canonical PNG encode + decode bit-exact check
    let png = encode_png(32, 32, &ref_img.pixels);
    let bounds = CanonicalBounds::default();
    let decoded = canonicalize_image_bytes(&png, Some("png"), &bounds).unwrap();
    assert_eq!(decoded.pixels, ref_img.pixels);

    // Reject APNG animated chunk (acTL) and 100000x100000 header cleanly before decoding
    let mut apng = png.clone();
    // Insert dummy acTL chunk name bytes inside a fake PNG chunk before IEND? Build cleanly: IHDR + acTL(8 bytes) + IDAT
    let insert_pos = 33usize;
    let mut actl = Vec::new();
    actl.extend_from_slice(&8u32.to_be_bytes());
    actl.extend_from_slice(b"acTL");
    actl.extend_from_slice(&[0u8; 12]); // data + crc
    apng.splice(insert_pos..insert_pos, actl);
    assert!(canonicalize_image_bytes(&apng, Some("png"), &bounds).is_err());

    assert!(build_commitment(&ref_img, &ref_img.input_sha256, 0, 16).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn proptest_geometry_and_reference_binding(w in 16u32..49, h in 16u32..49, tw in 8u32..25, th in 8u32..25) {
        let img = synth_rgba(w, h, 9);
        let other_ref = sha256_prefixed(b"other-image");
        let (c1, _) = build_commitment(&img, &img.input_sha256, tw, th).unwrap();
        let (c2, _) = build_commitment(&img, &other_ref, tw, th).unwrap();
        prop_assert_ne!(c1.merkle_root, c2.merkle_root);
    }
}
