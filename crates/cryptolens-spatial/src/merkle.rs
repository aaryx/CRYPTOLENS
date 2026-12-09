use crate::{
    CanonicalImage, PixelFormat, ProofStep, SiblingSide, SpatialCommitment, MAX_AUDIT_PATH_LEN,
    MAX_SPATIAL_TILES, SPATIAL_PROTOCOL_VERSION,
};
use cryptolens_types::{is_valid_sha256_asset_id, CryptolensError};
use sha2::{Digest, Sha256};

const LEAF_DOMAIN_TAG: &[u8; 26] = b"CRYPTOLENS-SPATIAL-LEAF-V1";
const NODE_DOMAIN_TAG: &[u8; 26] = b"CRYPTOLENS-SPATIAL-NODE-V1";

#[must_use]
pub fn parse_sha256_prefixed(s: &str) -> Option<[u8; 32]> {
    let hex_str = s.strip_prefix("sha256:")?;
    if hex_str.len() != 64 {
        return None;
    }
    let decoded = hex::decode(hex_str).ok()?;
    let arr: [u8; 32] = decoded.try_into().ok()?;
    Some(arr)
}

#[must_use]
pub fn format_sha256_prefixed(digest: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(digest))
}

#[must_use]
pub const fn largest_power_of_two_less_than(n: usize) -> usize {
    // Valid for n >= 2
    let bits = (usize::BITS - 1) - (n - 1).leading_zeros();
    1usize << bits
}

#[must_use]
pub fn hash_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(NODE_DOMAIN_TAG);
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes RFC 9162 §2.1 Merkle Tree Hash over slice of already-hashed leaves (`n >= 1`).
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> Result<[u8; 32], CryptolensError> {
    if leaves.is_empty() {
        return Err(CryptolensError::PolicyViolation(
            "merkle tree requires at least 1 leaf".into(),
        ));
    }
    Ok(mth_slice(leaves))
}

fn mth_slice(leaves: &[[u8; 32]]) -> [u8; 32] {
    let n = leaves.len();
    if n == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(n);
    let left = mth_slice(&leaves[..k]);
    let right = mth_slice(&leaves[k..]);
    hash_internal_node(&left, &right)
}

/// Generates leaf-to-root RFC 9162 inclusion audit path for `leaf_idx` in tree of size `leaves.len()`.
pub fn generate_audit_path(
    leaves: &[[u8; 32]],
    leaf_idx: usize,
) -> Result<Vec<(SiblingSide, [u8; 32])>, CryptolensError> {
    if leaves.is_empty() || leaf_idx >= leaves.len() {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_INVALID_LEAF_INDEX",
            detail: "leaf_idx out of tree range".into(),
        });
    }
    let mut steps = Vec::new();
    collect_audit_path(leaves, leaf_idx, &mut steps);
    Ok(steps)
}

fn collect_audit_path(
    leaves: &[[u8; 32]],
    leaf_idx: usize,
    out: &mut Vec<(SiblingSide, [u8; 32])>,
) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if leaf_idx < k {
        collect_audit_path(&leaves[..k], leaf_idx, out);
        out.push((SiblingSide::R, mth_slice(&leaves[k..])));
    } else {
        collect_audit_path(&leaves[k..], leaf_idx - k, out);
        out.push((SiblingSide::L, mth_slice(&leaves[..k])));
    }
}

fn expected_sides_for_index(idx: usize, n: usize, out: &mut Vec<SiblingSide>) {
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if idx < k {
        expected_sides_for_index(idx, k, out);
        out.push(SiblingSide::R);
    } else {
        expected_sides_for_index(idx - k, n - k, out);
        out.push(SiblingSide::L);
    }
}

/// Strictly verifies a leaf-to-root RFC 9162 inclusion path checking path length, step directions,
/// index bounds, and reconstructed root digest BEFORE any candidate comparison.
#[must_use]
pub fn verify_audit_path(
    leaf_hash: &[u8; 32],
    leaf_idx: usize,
    tree_size: usize,
    audit_path: &[ProofStep],
    expected_root: &[u8; 32],
) -> bool {
    if tree_size == 0 || leaf_idx >= tree_size || audit_path.len() > MAX_AUDIT_PATH_LEN {
        return false;
    }
    let mut expected_sides = Vec::new();
    expected_sides_for_index(leaf_idx, tree_size, &mut expected_sides);
    if audit_path.len() != expected_sides.len() {
        return false;
    }

    let mut cur = *leaf_hash;
    for (step, exp_side) in audit_path.iter().zip(expected_sides.iter()) {
        if step.side != *exp_side {
            return false;
        }
        let Some(sib) = parse_sha256_prefixed(&step.sibling_hash) else {
            return false;
        };
        cur = match step.side {
            SiblingSide::R => hash_internal_node(&cur, &sib),
            SiblingSide::L => hash_internal_node(&sib, &cur),
        };
    }
    &cur == expected_root
}

fn write_len_str(h: &mut Sha256, s: &str) -> Result<(), CryptolensError> {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len()).map_err(|_| CryptolensError::BoundsViolation {
        code: "FAILED_METADATA_SIZE_BOUNDS",
        detail: "string header exceeds u16 length".into(),
    })?;
    h.update(len.to_be_bytes());
    h.update(bytes);
    Ok(())
}

/// Validates geometry and computes deterministic leaf hashes via a reused row scratch buffer (`M03-T13`).
pub fn compute_tile_leaves(
    canonical: &CanonicalImage,
    reference_id: &str,
    tile_w: u32,
    tile_h: u32,
) -> Result<(u32, u32, Vec<[u8; 32]>), CryptolensError> {
    if !is_valid_sha256_asset_id(reference_id) {
        return Err(CryptolensError::InvalidAssetId(reference_id.into()));
    }
    if tile_w == 0 || tile_h == 0 || canonical.width == 0 || canonical.height == 0 {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_INVALID_TILE_GEOMETRY",
            detail: "tile and image dimensions must be non-zero".into(),
        });
    }
    let bpp: usize = match canonical.pixel_format {
        PixelFormat::Rgba8 => 4,
        PixelFormat::Rgb8 => 3,
    };
    let expected_len = usize::try_from(canonical.width)
        .ok()
        .and_then(|w| {
            usize::try_from(canonical.height)
                .ok()
                .and_then(|h| w.checked_mul(h))
        })
        .and_then(|px| px.checked_mul(bpp))
        .ok_or(CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "pixel buffer byte length overflow".into(),
        })?;
    if canonical.pixels.len() != expected_len {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_PIXEL_BUFFER_LENGTH",
            detail: format!(
                "expected {expected_len} canonical bytes, found {}",
                canonical.pixels.len()
            ),
        });
    }

    let cols = canonical.width.div_ceil(tile_w);
    let rows = canonical.height.div_ceil(tile_h);
    let tree_size_u64 =
        u64::from(rows)
            .checked_mul(u64::from(cols))
            .ok_or(CryptolensError::BoundsViolation {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "tile grid count overflow".into(),
            })?;
    let tree_size =
        usize::try_from(tree_size_u64).map_err(|_| CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "tile count exceeds platform usize".into(),
        })?;
    if tree_size == 0 || tree_size > MAX_SPATIAL_TILES {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_EXCESSIVE_TILE_COUNT",
            detail: format!("tile count {tree_size} outside 1..={MAX_SPATIAL_TILES}"),
        });
    }

    let pix_fmt_code: u8 = match canonical.pixel_format {
        PixelFormat::Rgba8 => 1,
        PixelFormat::Rgb8 => 2,
    };
    let stride = (canonical.width as usize) * bpp;
    let mut leaves = Vec::with_capacity(tree_size);
    // Reused scratch buffer eliminates per-tile heap allocations on large grids
    let max_tile_bytes = (tile_w as usize)
        .checked_mul(tile_h as usize)
        .and_then(|px| px.checked_mul(bpp))
        .ok_or(CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "tile byte capacity overflow".into(),
        })?;
    let mut scratch = Vec::with_capacity(max_tile_bytes.min(1024 * 1024));

    for r in 0..rows {
        let y0 = r * tile_w_or_h_coord(tile_h);
        let actual_h = tile_h.min(canonical.height - y0);
        for c in 0..cols {
            let x0 = c * tile_w_or_h_coord(tile_w);
            let actual_w = tile_w.min(canonical.width - x0);
            let row_bytes = (actual_w as usize) * bpp;

            scratch.clear();
            for dy in 0..actual_h {
                let start = ((y0 + dy) as usize) * stride + (x0 as usize) * bpp;
                scratch.extend_from_slice(&canonical.pixels[start..start + row_bytes]);
            }

            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(LEAF_DOMAIN_TAG);
            write_len_str(&mut h, SPATIAL_PROTOCOL_VERSION)?;
            write_len_str(&mut h, &canonical.profile_id)?;
            write_len_str(&mut h, "sha256")?;
            write_len_str(&mut h, reference_id)?;
            h.update(canonical.width.to_be_bytes());
            h.update(canonical.height.to_be_bytes());
            h.update([pix_fmt_code]);
            h.update(tile_w.to_be_bytes());
            h.update(tile_h.to_be_bytes());
            h.update(r.to_be_bytes());
            h.update(c.to_be_bytes());
            h.update(actual_w.to_be_bytes());
            h.update(actual_h.to_be_bytes());
            h.update(tree_size_u64.to_be_bytes());
            let tile_byte_len =
                u32::try_from(scratch.len()).map_err(|_| CryptolensError::BoundsViolation {
                    code: "FAILED_METADATA_SIZE_BOUNDS",
                    detail: "tile payload exceeds u32".into(),
                })?;
            h.update(tile_byte_len.to_be_bytes());
            h.update(&scratch);

            let out = h.finalize();
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&out);
            leaves.push(digest);
        }
    }

    Ok((rows, cols, leaves))
}

#[inline]
const fn tile_w_or_h_coord(v: u32) -> u32 {
    v
}

pub fn build_commitment_raw(
    canonical: &CanonicalImage,
    reference_id: &str,
    tile_w: u32,
    tile_h: u32,
) -> Result<(SpatialCommitment, Vec<[u8; 32]>), CryptolensError> {
    let (rows, cols, leaves) = compute_tile_leaves(canonical, reference_id, tile_w, tile_h)?;
    let root = compute_merkle_root(&leaves)?;
    let comm = SpatialCommitment {
        schema_version: "cryptolens.spatial_commitment.v1".to_string(),
        protocol_version: SPATIAL_PROTOCOL_VERSION.to_string(),
        canonical_profile_id: canonical.profile_id.clone(),
        hash_alg: "sha256".to_string(),
        reference_id: reference_id.to_string(),
        width: canonical.width,
        height: canonical.height,
        pixel_format: match canonical.pixel_format {
            PixelFormat::Rgba8 => "RGBA8".to_string(),
            PixelFormat::Rgb8 => "RGB8".to_string(),
        },
        tile_w,
        tile_h,
        rows,
        cols,
        tree_size: leaves.len() as u64,
        merkle_root: format_sha256_prefixed(&root),
        icc_present: canonical.icc_present,
        exif_orientation_baked: canonical.exif_orientation_baked,
    };
    Ok((comm, leaves))
}
