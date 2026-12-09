#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, generate_selective_proofs, hash_internal_node,
    verify_spatial_proof, CanonicalBounds, CanonicalImage, PixelFormat, ProofMode, RegionState,
    SiblingSide, SpatialProofBundle, PROFILE_PNG_LOSSLESS_V1,
};
use cryptolens_types::sha256_prefixed;
use image::{ImageFormat, RgbaImage};
use proptest::prelude::*;
use std::io::Cursor;

fn synth(w: u32, h: u32, seed: u8) -> CanonicalImage {
    let mut px = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            px.push((x as u8).wrapping_add(seed));
            px.push((y as u8).wrapping_mul(5).wrapping_add(seed));
            px.push(((x ^ y) as u8).wrapping_add(seed));
            px.push(255);
        }
    }
    let id = sha256_prefixed(&px);
    CanonicalImage {
        profile_id: PROFILE_PNG_LOSSLESS_V1.into(),
        width: w,
        height: h,
        pixel_format: PixelFormat::Rgba8,
        pixels: px,
        icc_present: false,
        exif_orientation_baked: 1,
        input_sha256: id,
    }
}

#[test]
fn property_domain_separation_and_edge_binding_verified() {
    // 0x01 || NODE vs 0x00 || LEAF never collide even on 64-byte internal child payload
    let left = [0xAAu8; 32];
    let right = [0xBBu8; 32];
    let n = hash_internal_node(&left, &right);
    let img = synth(32, 32, 1);
    let (c_16x16, leaves) = build_commitment(&img, &img.input_sha256, 16, 16).unwrap();
    assert_ne!(format!("sha256:{}", hex::encode(n)), leaves[0]);

    // Changing width vs height with same total buffer len changes root cleanly (INV-SP-04)
    let rect_a = synth(32, 16, 1);
    let rect_b = CanonicalImage {
        width: 16,
        height: 32,
        ..rect_a.clone()
    };
    let (ca, _) = build_commitment(&rect_a, &img.input_sha256, 16, 16).unwrap();
    let (cb, _) = build_commitment(&rect_b, &img.input_sha256, 16, 16).unwrap();
    assert_ne!(ca.merkle_root, cb.merkle_root);
    assert_ne!(c_16x16.merkle_root, ca.merkle_root);
}

#[test]
fn deterministic_5000_spatial_parser_and_proof_mutations_never_panic() {
    let base = synth(32, 32, 9);
    let mut png_bytes = Vec::new();
    RgbaImage::from_raw(32, 32, base.pixels.clone())
        .unwrap()
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .unwrap();
    let sel =
        generate_selective_proofs(&base, &base.input_sha256, 16, 16, &[[0, 0], [1, 1]]).unwrap();
    let sel_json = serde_json::to_vec(&sel).unwrap();

    let mut state: u64 = 0x5A17_9921_CAFE_BEEFu64;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let bounds = CanonicalBounds::default();
    let mut clean_accepted_broken_proofs = 0usize;

    // 2,500 container mutations + 2,500 proof JSON mutations = 5,000 bounded executions
    for i in 0..2500 {
        let mut mutated = png_bytes.clone();
        let r = next_u64() as usize;
        if i % 5 == 0 {
            let cut = (r % mutated.len().max(1)).max(1);
            mutated.truncate(cut);
        } else {
            let pos = r % mutated.len();
            mutated[pos] ^= ((r >> 8) as u8).max(1);
        }
        let _ = canonicalize_image_bytes(&mutated, Some("png"), &bounds);
    }

    for i in 0..2500 {
        let mut mutated_bundle = sel.clone();
        let r = next_u64() as usize;
        if i % 3 == 0 {
            let mut raw = sel_json.clone();
            let pos = r % raw.len();
            raw[pos] ^= ((r >> 8) as u8).max(1);
            if let Ok(parsed) = serde_json::from_slice::<SpatialProofBundle>(&raw) {
                let _ = verify_spatial_proof(&base, &parsed);
            }
        } else {
            if let Some(ref mut sp) = mutated_bundle.selective_proofs {
                if !sp.is_empty() && !sp[0].audit_path.is_empty() {
                    sp[0].audit_path[0].side = match sp[0].audit_path[0].side {
                        SiblingSide::L => SiblingSide::R,
                        SiblingSide::R => SiblingSide::L,
                    };
                }
            }
            if let Ok(res) = verify_spatial_proof(&base, &mutated_bundle) {
                if res.tile_states.get("0,0") == Some(&RegionState::VerifiedUnchanged) {
                    clean_accepted_broken_proofs += 1;
                }
            }
        }
    }

    assert_eq!(clean_accepted_broken_proofs, 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn proptest_determinism_coordinate_tree_size_and_root_only_invariants(
        w in 16u32..65,
        h in 16u32..65,
        tw in 8u32..33,
        th in 8u32..33,
        query_idx_seed in any::<usize>(),
    ) {
        let img = synth(w, h, 3);
        let (c1, l1) = build_commitment(&img, &img.input_sha256, tw, th).unwrap();
        let (c2, l2) = build_commitment(&img, &img.input_sha256, tw, th).unwrap();
        prop_assert_eq!(&c1, &c2);
        prop_assert_eq!(&l1, &l2);

        // Leaf swapping invalidates full tree root whenever >=2 leaves exist
        if l1.len() >= 2 && l1[0] != l1[1] {
            let mut swapped = l1.clone();
            swapped.swap(0, 1);
            let bad_full = SpatialProofBundle {
                schema_version: "cryptolens.spatial_proof.v1".into(),
                commitment: c1.clone(),
                proof_mode: ProofMode::FullAuthenticatedLeaves,
                leaf_hashes: Some(swapped),
                selective_proofs: None,
            };
            let ver = verify_spatial_proof(&img, &bad_full).unwrap();
            prop_assert_eq!(ver.invalid_proof_count, c1.tree_size);
            prop_assert!(ver.mismatched_coords.is_empty());
        }

        // Single queried selective tile covers 1/tree_size & keeps rest UNKNOWN_REGION
        let r = ((query_idx_seed / (c1.cols as usize)) % (c1.rows as usize)) as u32;
        let c = (query_idx_seed % (c1.cols as usize)) as u32;
        let sel = generate_selective_proofs(&img, &img.input_sha256, tw, th, &[[r, c]]).unwrap();
        let sel_map = verify_spatial_proof(&img, &sel).unwrap();
        prop_assert_eq!(sel_map.authenticated_tile_count, 1);
        prop_assert_eq!(sel_map.unknown_tile_count, c1.tree_size - 1);

        // Mutating pixel 0 in ROOT_ONLY yields root_only_broken_unlocalizable and zero coords
        let mut mod_img = img.clone();
        mod_img.pixels[0] ^= 0xFF;
        let root_bundle = SpatialProofBundle {
            schema_version: "cryptolens.spatial_proof.v1".into(),
            commitment: c1,
            proof_mode: ProofMode::RootOnly,
            leaf_hashes: None,
            selective_proofs: None,
        };
        let root_res = verify_spatial_proof(&mod_img, &root_bundle).unwrap();
        prop_assert!(root_res.root_only_broken_unlocalizable);
        prop_assert!(root_res.mismatched_coords.is_empty());
    }
}
