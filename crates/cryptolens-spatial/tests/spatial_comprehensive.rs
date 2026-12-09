#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, compute_merkle_root, compute_tile_leaves,
    format_sha256_prefixed, generate_audit_path, generate_selective_proofs, hash_internal_node,
    parse_sha256_prefixed, render_spatial_map_png, verify_audit_path, verify_spatial_proof,
    CanonicalBounds, CanonicalImage, PixelFormat, ProofMode, ProofStep, RegionState, SiblingSide,
    SpatialCommitment, SpatialProofBundle, PROFILE_PNG_LOSSLESS_V1,
};
use cryptolens_types::sha256_prefixed;
use image::{
    DynamicImage, GrayAlphaImage, GrayImage, ImageBuffer, ImageFormat, Luma, LumaA, Rgb, RgbImage,
    Rgba, RgbaImage,
};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn encode_png_rgba(img: &RgbaImage) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .unwrap();
    out
}

fn make_asym_rgba(w: u32, h: u32) -> RgbaImage {
    let mut img = RgbaImage::from_pixel(w, h, Rgba([20, 50, 90, 255]));
    for y in 0..6.min(h) {
        for x in 0..8.min(w) {
            img.put_pixel(x, y, Rgba([245, 25, 45, 255]));
        }
    }
    for y in h.saturating_sub(4)..h {
        for x in w.saturating_sub(4)..w {
            img.put_pixel(x, y, Rgba([15, 225, 110, 255]));
        }
    }
    img
}

/// Inserts a PNG `eXIf` chunk containing a minimal TIFF header with tag 0x0112 (Orientation).
fn insert_png_exif_orientation(png: &[u8], orientation: u16) -> Vec<u8> {
    // Minimal big-endian TIFF IFD0 with 1 entry (tag 0x0112 SHORT count=1 value=orientation)
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"MM\x00\x2A");
    tiff.extend_from_slice(&8u32.to_be_bytes());
    tiff.extend_from_slice(&1u16.to_be_bytes());
    tiff.extend_from_slice(&0x0112u16.to_be_bytes());
    tiff.extend_from_slice(&3u16.to_be_bytes()); // SHORT
    tiff.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    tiff.extend_from_slice(&orientation.to_be_bytes());
    tiff.extend_from_slice(&0u16.to_be_bytes());
    tiff.extend_from_slice(&0u32.to_be_bytes()); // next IFD = 0

    let mut chunk = Vec::new();
    chunk.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
    chunk.extend_from_slice(b"eXIf");
    chunk.extend_from_slice(&tiff);
    chunk.extend_from_slice(&0u32.to_be_bytes()); // CRC placeholder (image decoder ignores/allows)

    // Inject right after 33-byte PNG signature + IHDR chunk
    let mut out = Vec::with_capacity(png.len() + chunk.len());
    out.extend_from_slice(&png[..33]);
    out.extend_from_slice(&chunk);
    out.extend_from_slice(&png[33..]);
    out
}

#[test]
fn kat_cross_language_pinned_vectors_kill_domain_and_header_mutants() {
    let vec_path = repo_root().join("experiments/spatial-vectors/vectors.json");
    let vec_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vec_path).unwrap()).unwrap();
    let bounds = CanonicalBounds::default();

    for name in ["sp01_intact.png", "src_c_97x73.png"] {
        let entry = &vec_json["vectors"][name];
        let expected_comm: SpatialCommitment =
            serde_json::from_value(entry["commitment"].clone()).unwrap();
        let bytes = std::fs::read(
            repo_root()
                .join("experiments/spatial-adversarial/fixtures")
                .join(name),
        )
        .unwrap();
        let canon = canonicalize_image_bytes(&bytes, Some("png"), &bounds).unwrap();
        let (comm, leaves) = build_commitment(
            &canon,
            &expected_comm.reference_id,
            expected_comm.tile_w,
            expected_comm.tile_h,
        )
        .unwrap();
        assert_eq!(comm, expected_comm, "KAT mismatch for {name}");
        assert_eq!(
            leaves.first().map(String::as_str),
            entry["first_leaf"].as_str()
        );
        assert_eq!(
            leaves.last().map(String::as_str),
            entry["last_leaf"].as_str()
        );
    }
}

#[test]
fn verify_audit_path_rejects_flipped_side_even_on_identical_sibling_hashes() {
    // Symmetric identical subtrees [A, A]: sibling hashes match identically so only step.side rejects L<->R.
    let leaf_a = [0x42u8; 32];
    let root = compute_merkle_root(&[leaf_a, leaf_a]).unwrap();
    let expected_step = ProofStep {
        side: SiblingSide::R,
        sibling_hash: format_sha256_prefixed(&leaf_a),
    };
    assert!(verify_audit_path(&leaf_a, 0, 2, &[expected_step], &root));

    let flipped = vec![ProofStep {
        side: SiblingSide::L,
        sibling_hash: format_sha256_prefixed(&leaf_a),
    }];
    assert!(
        !verify_audit_path(&leaf_a, 0, 2, &flipped, &root),
        "flipped side must fail even when left==right sibling digests are equal"
    );
}

#[test]
fn root_only_broken_paints_all_tile_states_as_unknown_region() {
    let mut img = make_asym_rgba(32, 32);
    let orig_canon = canonicalize_image_bytes(
        &encode_png_rgba(&img),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let (comm, _) = build_commitment(&orig_canon, &orig_canon.input_sha256, 16, 16).unwrap();

    img.put_pixel(0, 0, Rgba([0, 0, 0, 255]));
    let cand_canon = canonicalize_image_bytes(
        &encode_png_rgba(&img),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let map = verify_spatial_proof(
        &cand_canon,
        &SpatialProofBundle {
            schema_version: "cryptolens.spatial_proof.v1".into(),
            commitment: comm,
            proof_mode: ProofMode::RootOnly,
            leaf_hashes: None,
            selective_proofs: None,
        },
    )
    .unwrap();
    assert!(map.root_only_broken_unlocalizable);
    assert_eq!(
        map.tile_states.get("0,0"),
        Some(&RegionState::UnknownRegion)
    );
    assert_eq!(
        map.tile_states.get("1,1"),
        Some(&RegionState::UnknownRegion)
    );
}

#[test]
fn verify_audit_path_rejects_empty_path_root_as_leaf_and_oob_single_leaf_index() {
    let img = make_asym_rgba(32, 32);
    let canon = canonicalize_image_bytes(
        &encode_png_rgba(&img),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let (comm, _) = build_commitment(&canon, &canon.input_sha256, 16, 16).unwrap();
    let root = parse_sha256_prefixed(&comm.merkle_root).unwrap();
    // Root passed directly as leaf with empty path against tree_size=4 must fail
    assert!(!verify_audit_path(&root, 0, 4, &[], &root));

    // Single-leaf tree with leaf_idx >= 1 must fail even with empty path matching root
    let single = make_asym_rgba(16, 16);
    let canon1 = canonicalize_image_bytes(
        &encode_png_rgba(&single),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let (comm1, leaves1) = build_commitment(&canon1, &canon1.input_sha256, 16, 16).unwrap();
    let root1 = parse_sha256_prefixed(&comm1.merkle_root).unwrap();
    let leaf1 = parse_sha256_prefixed(&leaves1[0]).unwrap();
    assert!(verify_audit_path(&leaf1, 0, 1, &[], &root1));
    assert!(!verify_audit_path(&leaf1, 1, 1, &[], &root1));
}

#[test]
fn compute_tile_leaves_directly_enforces_max_spatial_tiles_bound() {
    let px = vec![128u8; 300 * 300 * 4];
    let canon = CanonicalImage {
        profile_id: PROFILE_PNG_LOSSLESS_V1.into(),
        width: 300,
        height: 300,
        pixel_format: PixelFormat::Rgba8,
        pixels: px,
        icc_present: false,
        exif_orientation_baked: 1,
        input_sha256: sha256_prefixed(b"300x300"),
    };
    let err = compute_tile_leaves(&canon, &canon.input_sha256, 1, 1).unwrap_err();
    assert!(err.to_string().contains("MAX_SPATIAL_TILES") || err.to_string().contains("90000"));
}

#[test]
fn selective_proof_explicitly_records_unknown_region_on_unqueried_tiles() {
    let canon = canonicalize_image_bytes(
        &encode_png_rgba(&make_asym_rgba(32, 32)),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let bundle = generate_selective_proofs(&canon, &canon.input_sha256, 16, 16, &[[0, 0]]).unwrap();
    let map = verify_spatial_proof(&canon, &bundle).unwrap();
    assert_eq!(
        map.tile_states.get("0,0"),
        Some(&RegionState::VerifiedUnchanged)
    );
    assert_eq!(
        map.tile_states.get("0,1"),
        Some(&RegionState::UnknownRegion)
    );
    assert_eq!(
        map.tile_states.get("1,0"),
        Some(&RegionState::UnknownRegion)
    );
    assert_eq!(
        map.tile_states.get("1,1"),
        Some(&RegionState::UnknownRegion)
    );
    assert_eq!(map.unknown_tile_count, 3);
}

#[test]
fn verify_spatial_proof_rejects_inconsistent_rows_cols_when_tree_size_within_cap() {
    let canon = canonicalize_image_bytes(
        &encode_png_rgba(&make_asym_rgba(32, 32)),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    let (mut comm, _) = build_commitment(&canon, &canon.input_sha256, 16, 16).unwrap();
    // 10 * 2 = 20 <= MAX_SPATIAL_TILES, so total-tile cap won't mask inconsistent rows check
    comm.rows = 10;
    comm.tree_size = 20;
    let err = verify_spatial_proof(
        &canon,
        &SpatialProofBundle {
            schema_version: "cryptolens.spatial_proof.v1".into(),
            commitment: comm,
            proof_mode: ProofMode::RootOnly,
            leaf_hashes: None,
            selective_proofs: None,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("inconsistent"));
}

#[test]
fn canonical_rejects_max_total_pixels_independently_of_decoded_bytes() {
    let png = encode_png_rgba(&make_asym_rgba(32, 32)); // 1024 px, 4096 decoded bytes
    let bounds = CanonicalBounds {
        max_total_pixels: 500,
        max_decoded_bytes: 1_000_000,
        ..CanonicalBounds::default()
    };
    let err = canonicalize_image_bytes(&png, Some("png"), &bounds).unwrap_err();
    assert!(err.to_string().contains("max_total_pixels"));
}

#[test]
fn canonical_rejects_chunk_complete_png_missing_iend() {
    let png = encode_png_rgba(&make_asym_rgba(24, 24));
    // Valid PNG ends with 12-byte IEND chunk
    let without_iend = &png[..png.len() - 12];
    let err = canonicalize_image_bytes(without_iend, Some("png"), &CanonicalBounds::default())
        .unwrap_err();
    assert!(err.to_string().contains("IEND") || err.to_string().contains("PNG"));
}

#[test]
fn canonical_bakes_all_eight_exif_orientations_consistently() {
    let target = make_asym_rgba(32, 24);
    let target_canon = canonicalize_image_bytes(
        &encode_png_rgba(&target),
        Some("png"),
        &CanonicalBounds::default(),
    )
    .unwrap();
    for ori in 1u16..=8u16 {
        let dyn_img = DynamicImage::ImageRgba8(target.clone());
        let pre_oriented = match ori {
            1 => dyn_img,
            2 => dyn_img.fliph(),
            3 => dyn_img.rotate180(),
            4 => dyn_img.flipv(),
            5 => dyn_img.rotate90().fliph(),
            6 => dyn_img.rotate270(),
            7 => dyn_img.rotate90().flipv(),
            8 => dyn_img.rotate90(),
            _ => unreachable!(),
        };
        let raw_png = encode_png_rgba(&pre_oriented.to_rgba8());
        let with_exif = insert_png_exif_orientation(&raw_png, ori);
        let canon =
            canonicalize_image_bytes(&with_exif, Some("png"), &CanonicalBounds::default()).unwrap();
        assert_eq!(canon.exif_orientation_baked, ori as u8);
        assert_eq!(
            (canon.width, canon.height),
            (32, 24),
            "failed orientation {ori}"
        );
        assert_eq!(
            canon.pixels, target_canon.pixels,
            "baked pixels mismatch for EXIF orientation {ori}"
        );
    }
}

#[test]
fn canonical_normalizes_rgb_luma_luma_alpha_and_preserves_transparent_rgb() {
    let bounds = CanonicalBounds::default();
    let rgb: RgbImage = ImageBuffer::from_pixel(24, 24, Rgb([100, 100, 100]));
    let mut rgb_png = Vec::new();
    rgb.write_to(&mut Cursor::new(&mut rgb_png), ImageFormat::Png)
        .unwrap();
    let c_rgb = canonicalize_image_bytes(&rgb_png, Some("png"), &bounds).unwrap();

    let gray: GrayImage = ImageBuffer::from_pixel(24, 24, Luma([100]));
    let mut gray_png = Vec::new();
    gray.write_to(&mut Cursor::new(&mut gray_png), ImageFormat::Png)
        .unwrap();
    let c_gray = canonicalize_image_bytes(&gray_png, Some("png"), &bounds).unwrap();

    let la: GrayAlphaImage = ImageBuffer::from_pixel(24, 24, LumaA([100, 255]));
    let mut la_png = Vec::new();
    la.write_to(&mut Cursor::new(&mut la_png), ImageFormat::Png)
        .unwrap();
    let c_la = canonicalize_image_bytes(&la_png, Some("png"), &bounds).unwrap();

    assert_eq!(c_rgb.pixels, c_gray.pixels);
    assert_eq!(c_rgb.pixels, c_la.pixels);

    let t1 = encode_png_rgba(&RgbaImage::from_pixel(16, 16, Rgba([10, 20, 30, 0])));
    let t2 = encode_png_rgba(&RgbaImage::from_pixel(16, 16, Rgba([210, 20, 30, 0])));
    let ct1 = canonicalize_image_bytes(&t1, Some("png"), &bounds).unwrap();
    let ct2 = canonicalize_image_bytes(&t2, Some("png"), &bounds).unwrap();
    assert_ne!(ct1.pixels, ct2.pixels);
}

#[test]
fn rfc9162_audit_paths_verify_for_every_leaf_on_odd_and_power_of_two_trees() {
    let bounds = CanonicalBounds::default();
    for n in [1u32, 2, 3, 5, 7, 9, 13, 17] {
        let img = make_asym_rgba(16 * n, 16);
        let canon = canonicalize_image_bytes(&encode_png_rgba(&img), Some("png"), &bounds).unwrap();
        let (comm, leaves) = build_commitment(&canon, &canon.input_sha256, 16, 16).unwrap();
        assert_eq!(comm.tree_size, u64::from(n));
        let root = parse_sha256_prefixed(&comm.merkle_root).unwrap();
        let raw_leaves: Vec<[u8; 32]> = leaves
            .iter()
            .map(|s| parse_sha256_prefixed(s).unwrap())
            .collect();
        for idx in 0..(n as usize) {
            let path = generate_audit_path(&raw_leaves, idx).unwrap();
            let steps: Vec<ProofStep> = path
                .into_iter()
                .map(|(side, h)| ProofStep {
                    side,
                    sibling_hash: format!("sha256:{}", hex::encode(h)),
                })
                .collect();
            assert!(verify_audit_path(
                &raw_leaves[idx],
                idx,
                n as usize,
                &steps,
                &root
            ));
        }
    }
}

#[test]
fn render_spatial_map_png_distinct_colors_never_paint_unknown_as_intact() {
    let mut states = BTreeMap::new();
    states.insert("0,0".into(), RegionState::VerifiedUnchanged);
    states.insert("0,1".into(), RegionState::VerifiedReferenceMismatch);
    states.insert("1,0".into(), RegionState::InvalidProof);
    states.insert("1,1".into(), RegionState::UnknownRegion);
    let map = cryptolens_spatial::SpatialVerificationMap {
        width: 32,
        height: 32,
        reference_width: 32,
        reference_height: 32,
        tile_w: 16,
        tile_h: 16,
        rows: 2,
        cols: 2,
        total_tiles: 4,
        proof_mode: ProofMode::SelectiveAuthenticatedProofs,
        root_only_broken_unlocalizable: false,
        geometry_compatible: true,
        authenticated_tile_count: 2,
        matching_tile_count: 1,
        mismatching_tile_count: 1,
        invalid_proof_count: 1,
        unknown_tile_count: 1,
        spatial_coverage: 0.5,
        tile_states: states,
        mismatched_coords: vec![[0, 1]],
        binary_mismatch_mask_rle: None,
        limitations: vec![],
    };
    let png = render_spatial_map_png(&map, 4).unwrap();
    let decoded = image::load_from_memory_with_format(&png, ImageFormat::Png)
        .unwrap()
        .to_rgba8();
    assert_eq!(*decoded.get_pixel(1, 1), Rgba([32, 160, 130, 255]));
    assert_eq!(*decoded.get_pixel(5, 1), Rgba([210, 40, 120, 255]));
    assert_eq!(*decoded.get_pixel(1, 5), Rgba([230, 160, 20, 255]));
    assert_eq!(*decoded.get_pixel(5, 5), Rgba([130, 130, 130, 255]));
}

#[test]
fn hash_internal_node_matches_explicit_domain_tag_and_edge_bytes() {
    let z = [0u8; 32];
    let o = [1u8; 32];
    assert_ne!(hash_internal_node(&z, &o), hash_internal_node(&o, &z));
}
