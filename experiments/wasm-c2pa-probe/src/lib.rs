#![forbid(unsafe_code)]

use cryptolens_policy::{
    reconcile_v2, schedule_execution, ExecutionProfile, RuntimeResourceLimits,
    SchedulerInputDescriptor, TrustPolicyConfig,
};
use cryptolens_provenance::{
    inspect_media_bytes, verify_c2pa_asset_bytes, verify_candidate_against_c2pa_reference,
    verify_video_c2pa_bytes, C2paInspectOptions,
};
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, verify_spatial_proof, CanonicalBounds, ProofMode,
    SpatialProofBundle,
};
use cryptolens_types::{
    canonical_json_string, sha256_prefixed, EvidenceRecord, ExecutionMode, PolicyConfig,
    RuntimeCapabilityRecord,
};
use cryptolens_video::{
    extract_mp4_webcodecs_demux_index, inspect_bmff_bytes, verify_temporal_commitment,
    TemporalFrameDigest, TemporalSequenceBundle, VideoBoundsConfig,
};
use wasm_bindgen::prelude::*;

fn error_json(code: &str, detail: &str) -> String {
    serde_json::json!({
        "error": true,
        "code": code,
        "detail": detail,
    })
    .to_string()
}

fn non_empty_opt(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[wasm_bindgen]
pub fn inspect_media_in_wasm(asset_bytes: &[u8], expected_ext: &str, policy_json: &str) -> String {
    let policy: PolicyConfig = if policy_json.trim().is_empty() {
        PolicyConfig::default()
    } else {
        match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return error_json("POLICY_PARSE_ERROR", &e.to_string()),
        }
    };
    match inspect_media_bytes(asset_bytes, non_empty_opt(expected_ext), &policy) {
        Ok(asset) => canonical_json_string(&asset)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("INGESTION_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_c2pa_in_wasm(asset_bytes: &[u8], anchor_pem: &str) -> String {
    verify_c2pa_with_options_in_wasm(asset_bytes, "", anchor_pem, "", true, 0.0, &[])
}

#[wasm_bindgen]
pub fn verify_c2pa_with_options_in_wasm(
    asset_bytes: &[u8],
    expected_ext: &str,
    anchor_pem: &str,
    policy_json: &str,
    research_profile: bool,
    validation_epoch_secs: f64,
    sidecar_bytes: &[u8],
) -> String {
    let policy: PolicyConfig = if policy_json.trim().is_empty() {
        PolicyConfig::default()
    } else {
        match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return error_json("POLICY_PARSE_ERROR", &e.to_string()),
        }
    };
    let issued_epoch = 1_765_200_000_u64;
    let tp = if research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };
    let parsed_epoch = if validation_epoch_secs.is_finite()
        && validation_epoch_secs >= 1.0
        && validation_epoch_secs <= 9_007_199_254_740_991.0
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(validation_epoch_secs.trunc() as u64)
    } else {
        None
    };
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: non_empty_opt(anchor_pem).map(str::to_string),
        sidecar_manifest_bytes: if sidecar_bytes.is_empty() {
            None
        } else {
            Some(sidecar_bytes.to_vec())
        },
        validation_epoch: parsed_epoch,
        ..C2paInspectOptions::default()
    };
    match verify_c2pa_asset_bytes(
        asset_bytes,
        non_empty_opt(expected_ext),
        &policy,
        &tp,
        &opts,
    ) {
        Ok(out) => canonical_json_string(&out)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("INGESTION_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn commit_spatial_in_wasm(
    asset_bytes: &[u8],
    expected_ext: &str,
    tile_w: u32,
    tile_h: u32,
) -> String {
    let bounds = CanonicalBounds::default();
    match canonicalize_image_bytes(asset_bytes, non_empty_opt(expected_ext), &bounds) {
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
                        .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string()))
                }
                Err(e) => error_json("SPATIAL_ERROR", &e.to_string()),
            }
        }
        Err(e) => error_json("INGESTION_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_spatial_in_wasm(
    candidate_bytes: &[u8],
    expected_ext: &str,
    proof_json: &str,
) -> String {
    let bounds = CanonicalBounds::default();
    let cand = match canonicalize_image_bytes(candidate_bytes, non_empty_opt(expected_ext), &bounds)
    {
        Ok(c) => c,
        Err(e) => return error_json("INGESTION_ERROR", &e.to_string()),
    };
    let bundle: SpatialProofBundle = match serde_json::from_str(proof_json) {
        Ok(b) => b,
        Err(e) => return error_json("PROOF_PARSE_ERROR", &e.to_string()),
    };
    match verify_spatial_proof(&cand, &bundle) {
        Ok(map) => canonical_json_string(&map)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("SPATIAL_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_c2pa_spatial_in_wasm(
    reference_c2pa_bytes: &[u8],
    candidate_bytes: &[u8],
    expected_ext: &str,
    anchor_pem: &str,
    proof_json: &str,
) -> String {
    let policy = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: non_empty_opt(anchor_pem).map(str::to_string),
        ..C2paInspectOptions::default()
    };
    let bounds = CanonicalBounds::default();
    let bundle: SpatialProofBundle = match serde_json::from_str(proof_json) {
        Ok(b) => b,
        Err(e) => return error_json("PROOF_PARSE_ERROR", &e.to_string()),
    };
    let ext = non_empty_opt(expected_ext);
    match verify_candidate_against_c2pa_reference(
        candidate_bytes,
        ext,
        reference_c2pa_bytes,
        ext,
        Some(&bundle),
        &policy,
        &tp,
        &opts,
        &bounds,
    ) {
        Ok(out) => canonical_json_string(&out)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("SPATIAL_C2PA_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn reconcile_v2_in_wasm(records_json: &str, policy_json: &str) -> String {
    let records: Vec<EvidenceRecord> = match serde_json::from_str(records_json) {
        Ok(r) => r,
        Err(e) => return error_json("EVIDENCE_PARSE_ERROR", &e.to_string()),
    };
    let policy: PolicyConfig = if policy_json.trim().is_empty() {
        PolicyConfig::default()
    } else {
        match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return error_json("POLICY_PARSE_ERROR", &e.to_string()),
        }
    };
    match reconcile_v2(&records, &policy) {
        Ok(rep) => canonical_json_string(&rep)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("RECONCILE_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn schedule_plan_in_wasm(request_json: &str) -> String {
    let val: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return error_json("REQUEST_PARSE_ERROR", &e.to_string()),
    };
    let profile: ExecutionProfile = match val
        .get("profile")
        .cloned()
        .ok_or_else(|| "missing profile".to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
    {
        Ok(p) => p,
        Err(e) => return error_json("PROFILE_ERROR", &e),
    };
    let limits: RuntimeResourceLimits = match val.get("limits") {
        Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
            Ok(l) => l,
            Err(e) => return error_json("LIMITS_ERROR", &e.to_string()),
        },
        _ => RuntimeResourceLimits::for_profile(profile),
    };
    let input: SchedulerInputDescriptor = match val
        .get("input")
        .cloned()
        .ok_or_else(|| "missing input".to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
    {
        Ok(i) => i,
        Err(e) => return error_json("INPUT_ERROR", &e),
    };
    let caps: Vec<RuntimeCapabilityRecord> = match val
        .get("capabilities")
        .cloned()
        .ok_or_else(|| "missing capabilities".to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
    {
        Ok(c) => c,
        Err(e) => return error_json("CAPABILITIES_ERROR", &e),
    };
    match schedule_execution(profile, &limits, &input, &caps) {
        Ok(plan) => canonical_json_string(&plan)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("SCHEDULER_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn inspect_video_bmff_in_wasm(asset_bytes: &[u8]) -> String {
    let record = inspect_bmff_bytes(asset_bytes, &VideoBoundsConfig::default());
    canonical_json_string(&record)
        .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string()))
}

#[wasm_bindgen]
pub fn extract_mp4_webcodecs_index_in_wasm(asset_bytes: &[u8]) -> String {
    match extract_mp4_webcodecs_demux_index(asset_bytes, &VideoBoundsConfig::default()) {
        Ok(idx) => canonical_json_string(&idx)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("BMFF_DEMUX_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_video_c2pa_in_wasm(
    asset_bytes: &[u8],
    expected_ext: &str,
    anchor_pem: &str,
    policy_json: &str,
    research_profile: bool,
    validation_epoch_secs: f64,
    sidecar_bytes: &[u8],
) -> String {
    let policy: PolicyConfig = if policy_json.trim().is_empty() {
        PolicyConfig::default()
    } else {
        match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return error_json("POLICY_PARSE_ERROR", &e.to_string()),
        }
    };
    let issued_epoch = 1_765_200_000_u64;
    let tp = if research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };
    let parsed_epoch = if validation_epoch_secs.is_finite()
        && validation_epoch_secs >= 1.0
        && validation_epoch_secs <= 9_007_199_254_740_991.0
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(validation_epoch_secs.trunc() as u64)
    } else {
        None
    };
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: non_empty_opt(anchor_pem).map(str::to_string),
        sidecar_manifest_bytes: if sidecar_bytes.is_empty() {
            None
        } else {
            Some(sidecar_bytes.to_vec())
        },
        validation_epoch: parsed_epoch,
        ..C2paInspectOptions::default()
    };
    match verify_video_c2pa_bytes(
        asset_bytes,
        non_empty_opt(expected_ext),
        &policy,
        &tp,
        &opts,
        &VideoBoundsConfig::default(),
    ) {
        Ok(out) => canonical_json_string(&out)
            .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string())),
        Err(e) => error_json("VIDEO_C2PA_VERIFY_ERROR", &e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_temporal_commitment_in_wasm(candidate_frames_json: &str, bundle_json: &str) -> String {
    let frames: Vec<TemporalFrameDigest> = match serde_json::from_str(candidate_frames_json) {
        Ok(f) => f,
        Err(e) => return error_json("TEMPORAL_FRAMES_PARSE_ERROR", &e.to_string()),
    };
    let bundle: TemporalSequenceBundle = match serde_json::from_str(bundle_json) {
        Ok(b) => b,
        Err(e) => return error_json("TEMPORAL_BUNDLE_PARSE_ERROR", &e.to_string()),
    };
    let out = verify_temporal_commitment(&frames, &bundle);
    canonical_json_string(&out)
        .unwrap_or_else(|e| error_json("SERIALIZATION_ERROR", &e.to_string()))
}
