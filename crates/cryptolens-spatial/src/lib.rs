#![forbid(unsafe_code)]

pub mod canonical;
pub mod localize;
pub mod merkle;

pub use canonical::canonicalize_image_bytes;
pub use localize::{
    build_commitment, generate_selective_proofs, render_spatial_map_png, verify_spatial_proof,
};
pub use merkle::{
    compute_merkle_root, compute_tile_leaves, format_sha256_prefixed, generate_audit_path,
    hash_internal_node, parse_sha256_prefixed, verify_audit_path,
};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SPATIAL_PROTOCOL_VERSION: &str = "cryptolens.spatial.merkle.v1";
pub const PROFILE_PNG_LOSSLESS_V1: &str = "rgba8-exif-baked-lossless-v1";
pub const PROFILE_JPEG_ZUNE_V1: &str = "rgba8-exif-baked-zune-jpeg-v1";
pub const MAX_AUDIT_PATH_LEN: usize = 32;
pub const MAX_SPATIAL_TILES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PixelFormat {
    Rgba8,
    Rgb8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalImage {
    pub profile_id: String,
    pub width: u32,
    pub height: u32,
    pub pixel_format: PixelFormat,
    pub pixels: Vec<u8>,
    pub icc_present: bool,
    pub exif_orientation_baked: u8,
    pub input_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpatialCommitment {
    pub schema_version: String,
    pub protocol_version: String,
    pub canonical_profile_id: String,
    pub hash_alg: String,
    pub reference_id: String,
    pub width: u32,
    pub height: u32,
    pub pixel_format: String,
    pub tile_w: u32,
    pub tile_h: u32,
    pub rows: u32,
    pub cols: u32,
    pub tree_size: u64,
    pub merkle_root: String,
    pub icc_present: bool,
    pub exif_orientation_baked: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProofMode {
    RootOnly,
    FullAuthenticatedLeaves,
    SelectiveAuthenticatedProofs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SiblingSide {
    L,
    R,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofStep {
    pub side: SiblingSide,
    pub sibling_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectiveTileProof {
    pub row: u32,
    pub col: u32,
    pub reference_leaf_hash: String,
    pub audit_path: Vec<ProofStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpatialProofBundle {
    pub schema_version: String,
    pub commitment: SpatialCommitment,
    pub proof_mode: ProofMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf_hashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selective_proofs: Option<Vec<SelectiveTileProof>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegionState {
    VerifiedUnchanged,
    VerifiedReferenceMismatch,
    InvalidProof,
    UnknownRegion,
    UnsupportedGeometry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpatialVerificationMap {
    pub width: u32,
    pub height: u32,
    pub reference_width: u32,
    pub reference_height: u32,
    pub tile_w: u32,
    pub tile_h: u32,
    pub rows: u32,
    pub cols: u32,
    pub total_tiles: u64,
    pub proof_mode: ProofMode,
    pub root_only_broken_unlocalizable: bool,
    pub geometry_compatible: bool,
    pub authenticated_tile_count: u64,
    pub matching_tile_count: u64,
    pub mismatching_tile_count: u64,
    pub invalid_proof_count: u64,
    pub unknown_tile_count: u64,
    pub spatial_coverage: f64,
    pub tile_states: BTreeMap<String, RegionState>,
    pub mismatched_coords: Vec<[u32; 2]>,
    pub binary_mismatch_mask_rle: Option<Vec<u8>>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CanonicalBounds {
    pub max_file_bytes: usize,
    pub min_dimension_px: u32,
    pub max_total_pixels: u64,
    pub max_decoded_bytes: usize,
    pub max_tile_count: usize,
}

impl Default for CanonicalBounds {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            min_dimension_px: 16,
            max_total_pixels: 24_000_000,
            max_decoded_bytes: 96 * 1024 * 1024,
            max_tile_count: MAX_SPATIAL_TILES,
        }
    }
}
