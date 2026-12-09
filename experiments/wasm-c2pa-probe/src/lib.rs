#![forbid(unsafe_code)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{verify_c2pa_asset_bytes, C2paInspectOptions};
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, verify_spatial_proof, CanonicalBounds, ProofMode,
    SpatialProofBundle,
};
use cryptolens_types::{canonical_json_string, sha256_prefixed, ExecutionMode, PolicyConfig};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn verify_c2pa_in_wasm(asset_bytes: &[u8], anchor_pem: &str) -> String {
    let policy = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: if anchor_pem.trim().is_empty() {
            None
        } else {
            Some(anchor_pem.to_string())
        },
        ..C2paInspectOptions::default()
    };
    match verify_c2pa_asset_bytes(asset_bytes, None, &policy, &tp, &opts) {
        Ok(out) => canonical_json_string(&out).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Err(e) => format!("{{\"ingestion_error\":\"{}\"}}", e.to_string().replace('"', "'")),
    }
}

#[wasm_bindgen]
pub fn commit_spatial_in_wasm(
    asset_bytes: &[u8],
    expected_ext: &str,
    tile_w: u32,
    tile_h: u32,
) -> String {
    let ext = if expected_ext.trim().is_empty() {
        None
    } else {
        Some(expected_ext)
    };
    let bounds = CanonicalBounds::default();
    match canonicalize_image_bytes(asset_bytes, ext, &bounds) {
        Ok(canon) => {
            let ref_id = sha256_prefixed(&canon.pixels);
            match build_commitment(&canon, &ref_id, tile_w, tile_h) {
                Ok((comm, leaves)) => {
                    let bundle = SpatialProofBundle {
                        schema_version: "cryptolens.spatial_proof.v1".into(),
                        commitment: comm,
                        proof_mode: ProofMode::FullAuthenticatedLeaves,
                        leaf_hashes: Some(leaves),
                        selective_proofs: None,
                    };
                    canonical_json_string(&bundle)
                        .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
                }
                Err(e) => format!("{{\"spatial_error\":\"{}\"}}", e.to_string().replace('"', "'")),
            }
        }
        Err(e) => format!("{{\"ingestion_error\":\"{}\"}}", e.to_string().replace('"', "'")),
    }
}

#[wasm_bindgen]
pub fn verify_spatial_in_wasm(
    candidate_bytes: &[u8],
    expected_ext: &str,
    proof_json: &str,
) -> String {
    let ext = if expected_ext.trim().is_empty() {
        None
    } else {
        Some(expected_ext)
    };
    let bounds = CanonicalBounds::default();
    let cand = match canonicalize_image_bytes(candidate_bytes, ext, &bounds) {
        Ok(c) => c,
        Err(e) => return format!("{{\"ingestion_error\":\"{}\"}}", e.to_string().replace('"', "'")),
    };
    let bundle: SpatialProofBundle = match serde_json::from_str(proof_json) {
        Ok(b) => b,
        Err(e) => return format!("{{\"proof_parse_error\":\"{}\"}}", e.to_string().replace('"', "'")),
    };
    match verify_spatial_proof(&cand, &bundle) {
        Ok(map) => canonical_json_string(&map).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Err(e) => format!("{{\"spatial_error\":\"{}\"}}", e.to_string().replace('"', "'")),
    }
}
