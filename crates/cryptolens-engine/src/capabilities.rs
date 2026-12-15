use cryptolens_provenance::C2PA_SDK_VERSION;
use cryptolens_types::{CapabilityOutcome, ExecutionBackend, RuntimeCapabilityRecord};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PRODUCT_VERSION: &str = "0.3.0-preview";
pub const PUBLIC_AUDIT_SCHEMA_VERSION: &str = "cryptolens.audit_report.v1.1";
pub const LEGACY_AUDIT_SCHEMA_VERSION_V1: &str = "cryptolens.audit_report.v1";
pub const EVIDENCE_BUNDLE_SCHEMA_VERSION: &str = "cryptolens.evidence_bundle.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeVersionInfo {
    pub product_version: String,
    pub c2pa_sdk_version: String,
    pub policy_version: String,
    pub runtime_versions: BTreeMap<String, String>,
}

impl Default for RuntimeVersionInfo {
    fn default() -> Self {
        let mut rv = BTreeMap::new();
        rv.insert("rust_engine".into(), PRODUCT_VERSION.into());
        rv.insert("c2pa_rs".into(), C2PA_SDK_VERSION.into());
        rv.insert("target_os".into(), std::env::consts::OS.into());
        rv.insert("target_arch".into(), std::env::consts::ARCH.into());
        Self {
            product_version: PRODUCT_VERSION.into(),
            c2pa_sdk_version: C2PA_SDK_VERSION.into(),
            policy_version: "1.0.0".into(),
            runtime_versions: rv,
        }
    }
}

/// Discover actual verified native execution capabilities without inventing GPU hardware support.
#[must_use]
pub fn discover_native_capabilities() -> Vec<RuntimeCapabilityRecord> {
    let cpu = RuntimeCapabilityRecord {
        schema_version: "cryptolens.runtime_capability.v1".into(),
        backend: ExecutionBackend::NativeCpu,
        requested_provider: "native_cpu".into(),
        actual_provider: "native_cpu".into(),
        outcome: CapabilityOutcome::SuccessfulExecution,
        browser_user_agent: None,
        adapter_vendor: None,
        adapter_architecture: Some(std::env::consts::ARCH.into()),
        adapter_description: Some(format!("Native {} CPU backend", std::env::consts::OS)),
        is_software_renderer: true,
        hardware_accelerated_verified: false,
        wasm_simd_supported: false,
        cross_origin_isolated: false,
        threading_supported: true,
        max_buffer_size_bytes: None,
        max_storage_buffer_binding_size_bytes: None,
        failure_reason: None,
        fallback_from: None,
    };

    let gpu = RuntimeCapabilityRecord {
        schema_version: "cryptolens.runtime_capability.v1".into(),
        backend: ExecutionBackend::NativeGpuDirectml,
        requested_provider: "native_gpu".into(),
        actual_provider: "none".into(),
        outcome: CapabilityOutcome::Unsupported,
        browser_user_agent: None,
        adapter_vendor: None,
        adapter_architecture: None,
        adapter_description: None,
        is_software_renderer: false,
        hardware_accelerated_verified: false,
        wasm_simd_supported: false,
        cross_origin_isolated: false,
        threading_supported: false,
        max_buffer_size_bytes: None,
        max_storage_buffer_binding_size_bytes: None,
        failure_reason: Some(
            "Native Rust CLI executes deterministic crypto/BMFF verification on CPU without unverified GPU inference providers".into(),
        ),
        fallback_from: None,
    };

    vec![cpu, gpu]
}
