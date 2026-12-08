#![forbid(unsafe_code)]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{verify_c2pa_asset_bytes, C2paInspectOptions};
use cryptolens_types::{canonical_json_string, ExecutionMode, PolicyConfig};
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
