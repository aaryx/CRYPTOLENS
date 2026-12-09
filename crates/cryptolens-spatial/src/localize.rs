use crate::merkle::{
    build_commitment_raw, compute_merkle_root, compute_tile_leaves, format_sha256_prefixed,
    generate_audit_path, parse_sha256_prefixed, verify_audit_path,
};
use crate::{
    CanonicalImage, PixelFormat, ProofMode, ProofStep, RegionState, SelectiveTileProof,
    SpatialCommitment, SpatialProofBundle, SpatialVerificationMap, MAX_AUDIT_PATH_LEN,
    MAX_SPATIAL_TILES, SPATIAL_PROTOCOL_VERSION,
};
use cryptolens_types::CryptolensError;
use image::{ImageFormat, Rgba, RgbaImage};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

pub fn build_commitment(
    canonical: &CanonicalImage,
    reference_id: &str,
    tile_w: u32,
    tile_h: u32,
) -> Result<(SpatialCommitment, Vec<String>), CryptolensError> {
    let (comm, raw_leaves) = build_commitment_raw(canonical, reference_id, tile_w, tile_h)?;
    let leaves = raw_leaves.iter().map(format_sha256_prefixed).collect();
    Ok((comm, leaves))
}

pub fn generate_selective_proofs(
    canonical: &CanonicalImage,
    reference_id: &str,
    tile_w: u32,
    tile_h: u32,
    coords: &[[u32; 2]],
) -> Result<SpatialProofBundle, CryptolensError> {
    let (comm, raw_leaves) = build_commitment_raw(canonical, reference_id, tile_w, tile_h)?;
    let mut seen = BTreeSet::new();
    let mut proofs = Vec::with_capacity(coords.len());
    for &[r, c] in coords {
        if r >= comm.rows || c >= comm.cols {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_INVALID_TILE_COORDINATE",
                detail: format!("tile ({r},{c}) outside grid {}x{}", comm.rows, comm.cols),
            });
        }
        if !seen.insert((r, c)) {
            return Err(CryptolensError::PolicyViolation(format!(
                "duplicate selective coordinate ({r},{c})"
            )));
        }
        let idx = (r as usize) * (comm.cols as usize) + (c as usize);
        let path = generate_audit_path(&raw_leaves, idx)?;
        proofs.push(SelectiveTileProof {
            row: r,
            col: c,
            reference_leaf_hash: format_sha256_prefixed(&raw_leaves[idx]),
            audit_path: path
                .into_iter()
                .map(|(side, h)| ProofStep {
                    side,
                    sibling_hash: format_sha256_prefixed(&h),
                })
                .collect(),
        });
    }
    Ok(SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".to_string(),
        commitment: comm,
        proof_mode: ProofMode::SelectiveAuthenticatedProofs,
        leaf_hashes: None,
        selective_proofs: Some(proofs),
    })
}

fn validate_commitment_header(c: &SpatialCommitment) -> Result<[u8; 32], CryptolensError> {
    if c.schema_version != "cryptolens.spatial_commitment.v1"
        || c.protocol_version != SPATIAL_PROTOCOL_VERSION
        || c.hash_alg != "sha256"
    {
        return Err(CryptolensError::PolicyViolation(
            "unsupported spatial commitment version or hash algorithm".into(),
        ));
    }
    if c.tile_w == 0 || c.tile_h == 0 || c.width == 0 || c.height == 0 {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_INVALID_TILE_GEOMETRY",
            detail: "commitment contains zero geometry".into(),
        });
    }
    let expected_cols = c.width.div_ceil(c.tile_w);
    let expected_rows = c.height.div_ceil(c.tile_h);
    let expected_tree = u64::from(expected_rows)
        .checked_mul(u64::from(expected_cols))
        .ok_or(CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "commitment grid overflow".into(),
        })?;
    if c.rows != expected_rows || c.cols != expected_cols || c.tree_size != expected_tree {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_INCONSISTENT_COMMITMENT_GRID",
            detail: "commitment rows/cols/tree_size inconsistent with dimensions".into(),
        });
    }
    if expected_tree == 0 || expected_tree > MAX_SPATIAL_TILES as u64 {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_EXCESSIVE_TILE_COUNT",
            detail: "commitment tree_size exceeds MAX_SPATIAL_TILES".into(),
        });
    }
    parse_sha256_prefixed(&c.merkle_root).ok_or_else(|| CryptolensError::MalformedMedia {
        code: "FAILED_MALFORMED_MERKLE_ROOT",
        detail: "invalid merkle_root sha256 digest".into(),
    })
}

fn key(r: u32, c: u32) -> String {
    format!("{r},{c}")
}

#[allow(clippy::too_many_lines)]
pub fn verify_spatial_proof(
    candidate: &CanonicalImage,
    bundle: &SpatialProofBundle,
) -> Result<SpatialVerificationMap, CryptolensError> {
    if bundle.schema_version != "cryptolens.spatial_proof.v1" {
        return Err(CryptolensError::PolicyViolation(
            "invalid spatial proof bundle schema_version".into(),
        ));
    }
    let comm = &bundle.commitment;
    let trusted_root = validate_commitment_header(comm)?;
    let total_tiles = comm.tree_size;

    let cand_fmt_str = match candidate.pixel_format {
        PixelFormat::Rgba8 => "RGBA8",
        PixelFormat::Rgb8 => "RGB8",
    };

    // Geometry / profile compatibility check MUST hold before tile comparison
    if candidate.width != comm.width
        || candidate.height != comm.height
        || cand_fmt_str != comm.pixel_format
        || candidate.profile_id != comm.canonical_profile_id
    {
        return Ok(SpatialVerificationMap {
            width: candidate.width,
            height: candidate.height,
            reference_width: comm.width,
            reference_height: comm.height,
            tile_w: comm.tile_w,
            tile_h: comm.tile_h,
            rows: comm.rows,
            cols: comm.cols,
            total_tiles,
            proof_mode: bundle.proof_mode,
            root_only_broken_unlocalizable: false,
            geometry_compatible: false,
            authenticated_tile_count: 0,
            matching_tile_count: 0,
            mismatching_tile_count: 0,
            invalid_proof_count: 0,
            unknown_tile_count: total_tiles,
            spatial_coverage: 0.0,
            tile_states: BTreeMap::new(),
            mismatched_coords: Vec::new(),
            binary_mismatch_mask_rle: None,
            limitations: vec![format!(
                "Incompatible candidate geometry or canonical profile ({}x{} {}) vs reference ({}x{} {}); tile-level comparison cannot proceed (INV-SP-07).",
                candidate.width,
                candidate.height,
                candidate.profile_id,
                comm.width,
                comm.height,
                comm.canonical_profile_id
            )],
        });
    }

    let (_, _, cand_leaves) =
        compute_tile_leaves(candidate, &comm.reference_id, comm.tile_w, comm.tile_h)?;
    let cand_root = compute_merkle_root(&cand_leaves)?;

    match bundle.proof_mode {
        ProofMode::RootOnly => {
            let intact = cand_root == trusted_root;
            let mut tile_states = BTreeMap::new();
            let (auth_cnt, match_cnt, unk_cnt, cov) = if intact {
                for r in 0..comm.rows {
                    for c in 0..comm.cols {
                        tile_states.insert(key(r, c), RegionState::VerifiedUnchanged);
                    }
                }
                (total_tiles, total_tiles, 0, 1.0)
            } else {
                // INV-SP-01: ROOT_ONLY NEVER populates localized mismatched coords
                for r in 0..comm.rows {
                    for c in 0..comm.cols {
                        tile_states.insert(key(r, c), RegionState::UnknownRegion);
                    }
                }
                (0, 0, total_tiles, 0.0)
            };
            let mut lims = vec![
                "Tile-level matches reflect canonical pixel grid conformance, never factual scene truth."
                    .to_string(),
            ];
            if !intact {
                lims.push(
                    "ROOT_ONLY proof commitment mismatched candidate root; no leaf hashes or inclusion proofs available to localize changed tiles (INV-SP-01)."
                        .to_string(),
                );
            }
            Ok(SpatialVerificationMap {
                width: candidate.width,
                height: candidate.height,
                reference_width: comm.width,
                reference_height: comm.height,
                tile_w: comm.tile_w,
                tile_h: comm.tile_h,
                rows: comm.rows,
                cols: comm.cols,
                total_tiles,
                proof_mode: ProofMode::RootOnly,
                root_only_broken_unlocalizable: !intact,
                geometry_compatible: true,
                authenticated_tile_count: auth_cnt,
                matching_tile_count: match_cnt,
                mismatching_tile_count: 0,
                invalid_proof_count: 0,
                unknown_tile_count: unk_cnt,
                spatial_coverage: cov,
                tile_states,
                mismatched_coords: Vec::new(),
                binary_mismatch_mask_rle: None,
                limitations: lims,
            })
        }
        ProofMode::FullAuthenticatedLeaves => {
            let ref_leaf_strs = bundle.leaf_hashes.as_ref().ok_or_else(|| {
                CryptolensError::PolicyViolation(
                    "FULL_AUTHENTICATED_LEAVES requires leaf_hashes".into(),
                )
            })?;
            if ref_leaf_strs.len() != total_tiles as usize {
                return Err(CryptolensError::MalformedMedia {
                    code: "FAILED_INVALID_PROOF_LENGTH",
                    detail: format!(
                        "leaf_hashes count {} != tree_size {total_tiles}",
                        ref_leaf_strs.len()
                    ),
                });
            }
            let mut ref_leaves = Vec::with_capacity(ref_leaf_strs.len());
            for ls in ref_leaf_strs {
                let arr = parse_sha256_prefixed(ls).ok_or(CryptolensError::MalformedMedia {
                    code: "FAILED_MALFORMED_LEAF_HASH",
                    detail: "invalid leaf sha256 digest".into(),
                })?;
                ref_leaves.push(arr);
            }
            // INV-SP-02: Authenticate all reference leaves against committed root BEFORE comparing
            let reconstructed = compute_merkle_root(&ref_leaves)?;
            if reconstructed != trusted_root {
                let mut tile_states = BTreeMap::new();
                for r in 0..comm.rows {
                    for c in 0..comm.cols {
                        tile_states.insert(key(r, c), RegionState::InvalidProof);
                    }
                }
                return Ok(SpatialVerificationMap {
                    width: candidate.width,
                    height: candidate.height,
                    reference_width: comm.width,
                    reference_height: comm.height,
                    tile_w: comm.tile_w,
                    tile_h: comm.tile_h,
                    rows: comm.rows,
                    cols: comm.cols,
                    total_tiles,
                    proof_mode: ProofMode::FullAuthenticatedLeaves,
                    root_only_broken_unlocalizable: false,
                    geometry_compatible: true,
                    authenticated_tile_count: 0,
                    matching_tile_count: 0,
                    mismatching_tile_count: 0,
                    invalid_proof_count: total_tiles,
                    unknown_tile_count: 0,
                    spatial_coverage: 0.0,
                    tile_states,
                    mismatched_coords: Vec::new(),
                    binary_mismatch_mask_rle: None,
                    limitations: vec![
                        "Supplied FULL_AUTHENTICATED_LEAVES failed root authentication; proof material rejected without claiming tile modifications."
                            .to_string(),
                    ],
                });
            }

            let mut tile_states = BTreeMap::new();
            let mut mismatched_coords = Vec::new();
            let mut match_cnt = 0u64;
            let mut mismatch_cnt = 0u64;
            let mut mask_bits = Vec::with_capacity(total_tiles as usize);

            for r in 0..comm.rows {
                for c in 0..comm.cols {
                    let idx = (r as usize) * (comm.cols as usize) + (c as usize);
                    if cand_leaves[idx] == ref_leaves[idx] {
                        tile_states.insert(key(r, c), RegionState::VerifiedUnchanged);
                        match_cnt += 1;
                        mask_bits.push(0);
                    } else {
                        tile_states.insert(key(r, c), RegionState::VerifiedReferenceMismatch);
                        mismatched_coords.push([r, c]);
                        mismatch_cnt += 1;
                        mask_bits.push(1);
                    }
                }
            }

            Ok(SpatialVerificationMap {
                width: candidate.width,
                height: candidate.height,
                reference_width: comm.width,
                reference_height: comm.height,
                tile_w: comm.tile_w,
                tile_h: comm.tile_h,
                rows: comm.rows,
                cols: comm.cols,
                total_tiles,
                proof_mode: ProofMode::FullAuthenticatedLeaves,
                root_only_broken_unlocalizable: false,
                geometry_compatible: true,
                authenticated_tile_count: total_tiles,
                matching_tile_count: match_cnt,
                mismatching_tile_count: mismatch_cnt,
                invalid_proof_count: 0,
                unknown_tile_count: 0,
                spatial_coverage: 1.0,
                tile_states,
                mismatched_coords,
                binary_mismatch_mask_rle: Some(mask_bits),
                limitations: vec![
                    format!(
                        "Tile granularity is {}x{}px; mismatch identifies affected tile(s), not exact modified pixels within each tile.",
                        comm.tile_w, comm.tile_h
                    ),
                ],
            })
        }
        ProofMode::SelectiveAuthenticatedProofs => {
            let entries = bundle.selective_proofs.as_ref().ok_or_else(|| {
                CryptolensError::PolicyViolation(
                    "SELECTIVE_AUTHENTICATED_PROOFS requires selective_proofs".into(),
                )
            })?;
            if entries.len() > MAX_SPATIAL_TILES {
                return Err(CryptolensError::BoundsViolation {
                    code: "FAILED_EXCESSIVE_TILE_COUNT",
                    detail: "selective_proofs length exceeds ceiling".into(),
                });
            }

            let mut tile_states = BTreeMap::new();
            for r in 0..comm.rows {
                for c in 0..comm.cols {
                    tile_states.insert(key(r, c), RegionState::UnknownRegion);
                }
            }

            let mut seen = BTreeSet::new();
            let mut mismatched_coords = Vec::new();
            let mut auth_cnt = 0u64;
            let mut match_cnt = 0u64;
            let mut mismatch_cnt = 0u64;
            let mut invalid_cnt = 0u64;

            for item in entries {
                if item.row >= comm.rows || item.col >= comm.cols {
                    return Err(CryptolensError::BoundsViolation {
                        code: "FAILED_INVALID_TILE_COORDINATE",
                        detail: "selective proof coordinate outside grid".into(),
                    });
                }
                if !seen.insert((item.row, item.col)) {
                    return Err(CryptolensError::PolicyViolation(format!(
                        "duplicate selective proof coordinate ({},{})",
                        item.row, item.col
                    )));
                }
                if item.audit_path.len() > MAX_AUDIT_PATH_LEN {
                    return Err(CryptolensError::BoundsViolation {
                        code: "FAILED_EXCESSIVE_PROOF_DEPTH",
                        detail: "selective audit_path length > 32".into(),
                    });
                }

                let idx = (item.row as usize) * (comm.cols as usize) + (item.col as usize);
                let ref_leaf_opt = parse_sha256_prefixed(&item.reference_leaf_hash);
                let proof_valid = ref_leaf_opt.is_some_and(|ref_leaf| {
                    verify_audit_path(
                        &ref_leaf,
                        idx,
                        total_tiles as usize,
                        &item.audit_path,
                        &trusted_root,
                    )
                });

                if !proof_valid {
                    tile_states.insert(key(item.row, item.col), RegionState::InvalidProof);
                    invalid_cnt += 1;
                } else {
                    auth_cnt += 1;
                    let ref_leaf = ref_leaf_opt.unwrap_or([0u8; 32]);
                    if cand_leaves[idx] == ref_leaf {
                        tile_states.insert(key(item.row, item.col), RegionState::VerifiedUnchanged);
                        match_cnt += 1;
                    } else {
                        tile_states.insert(
                            key(item.row, item.col),
                            RegionState::VerifiedReferenceMismatch,
                        );
                        mismatched_coords.push([item.row, item.col]);
                        mismatch_cnt += 1;
                    }
                }
            }

            let unk_cnt = total_tiles.saturating_sub(auth_cnt + invalid_cnt);
            let coverage = (auth_cnt as f64) / (total_tiles as f64);

            Ok(SpatialVerificationMap {
                width: candidate.width,
                height: candidate.height,
                reference_width: comm.width,
                reference_height: comm.height,
                tile_w: comm.tile_w,
                tile_h: comm.tile_h,
                rows: comm.rows,
                cols: comm.cols,
                total_tiles,
                proof_mode: ProofMode::SelectiveAuthenticatedProofs,
                root_only_broken_unlocalizable: false,
                geometry_compatible: true,
                authenticated_tile_count: auth_cnt,
                matching_tile_count: match_cnt,
                mismatching_tile_count: mismatch_cnt,
                invalid_proof_count: invalid_cnt,
                unknown_tile_count: unk_cnt,
                spatial_coverage: coverage,
                tile_states,
                mismatched_coords,
                binary_mismatch_mask_rle: None,
                limitations: vec![format!(
                    "Selective verification covered {auth_cnt}/{total_tiles} tiles; {unk_cnt} unqueried tiles remain UNKNOWN_REGION and {invalid_cnt} tiles failed inclusion proof verification."
                )],
            })
        }
    }
}

/// Renders an explicit state-coded PNG map where UNKNOWN_REGION is mid-gray, INVALID_PROOF is amber,
/// VERIFIED_REFERENCE_MISMATCH is magenta, and VERIFIED_UNCHANGED is teal (never painting unknown as intact).
pub fn render_spatial_map_png(
    map: &SpatialVerificationMap,
    cell_px: u32,
) -> Result<Vec<u8>, CryptolensError> {
    let cell = cell_px.clamp(2, 64);
    let img_w = map
        .cols
        .checked_mul(cell)
        .ok_or(CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "visualization width overflow".into(),
        })?;
    let img_h = map
        .rows
        .checked_mul(cell)
        .ok_or(CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "visualization height overflow".into(),
        })?;
    if u64::from(img_w) * u64::from(img_h) > 4_000_000 {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_DECOMPRESSION_PIXEL_BOMB",
            detail: "visualization exceeds 4MP ceiling".into(),
        });
    }
    let mut img = RgbaImage::new(img_w, img_h);
    for r in 0..map.rows {
        for c in 0..map.cols {
            let state = map
                .tile_states
                .get(&key(r, c))
                .copied()
                .unwrap_or(RegionState::UnknownRegion);
            let color = match state {
                RegionState::VerifiedUnchanged => Rgba([32, 160, 130, 255]),
                RegionState::VerifiedReferenceMismatch => Rgba([210, 40, 120, 255]),
                RegionState::InvalidProof => Rgba([230, 160, 20, 255]),
                RegionState::UnknownRegion => Rgba([130, 130, 130, 255]),
                RegionState::UnsupportedGeometry => Rgba([60, 60, 90, 255]),
            };
            for dy in 0..cell {
                for dx in 0..cell {
                    img.put_pixel(c * cell + dx, r * cell + dy, color);
                }
            }
        }
    }
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
    Ok(out)
}
