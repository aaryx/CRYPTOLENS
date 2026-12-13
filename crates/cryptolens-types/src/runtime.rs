use crate::error::CryptolensError;
use serde::{Deserialize, Serialize};

pub const RUNTIME_CAPABILITY_SCHEMA_VERSION: &str = "cryptolens.runtime_capability.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionBackend {
    NativeCpu,
    WasmCpu,
    WasmSimd,
    Webgpu,
    NativeGpuDirectml,
    NativeGpuCuda,
}

impl ExecutionBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeCpu => "native_cpu",
            Self::WasmCpu => "wasm_cpu",
            Self::WasmSimd => "wasm_simd",
            Self::Webgpu => "webgpu",
            Self::NativeGpuDirectml => "native_gpu_directml",
            Self::NativeGpuCuda => "native_gpu_cuda",
        }
    }

    #[must_use]
    pub const fn is_gpu_backend(self) -> bool {
        matches!(
            self,
            Self::Webgpu | Self::NativeGpuDirectml | Self::NativeGpuCuda
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityOutcome {
    Supported,
    Unsupported,
    ExplicitlyDisabled,
    InitializationFailure,
    RuntimeFailure,
    SuccessfulExecution,
}

impl CapabilityOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::ExplicitlyDisabled => "explicitly_disabled",
            Self::InitializationFailure => "initialization_failure",
            Self::RuntimeFailure => "runtime_failure",
            Self::SuccessfulExecution => "successful_execution",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilityRecord {
    pub schema_version: String,
    pub backend: ExecutionBackend,
    pub requested_provider: String,
    pub actual_provider: String,
    pub outcome: CapabilityOutcome,
    #[serde(default)]
    pub browser_user_agent: Option<String>,
    #[serde(default)]
    pub adapter_vendor: Option<String>,
    #[serde(default)]
    pub adapter_architecture: Option<String>,
    #[serde(default)]
    pub adapter_description: Option<String>,
    pub is_software_renderer: bool,
    pub hardware_accelerated_verified: bool,
    pub wasm_simd_supported: bool,
    pub cross_origin_isolated: bool,
    pub threading_supported: bool,
    #[serde(default)]
    pub max_buffer_size_bytes: Option<u64>,
    #[serde(default)]
    pub max_storage_buffer_binding_size_bytes: Option<u64>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub fallback_from: Option<ExecutionBackend>,
}

impl RuntimeCapabilityRecord {
    #[must_use]
    pub fn native_cpu_default() -> Self {
        Self {
            schema_version: RUNTIME_CAPABILITY_SCHEMA_VERSION.to_string(),
            backend: ExecutionBackend::NativeCpu,
            requested_provider: "CPUExecutionProvider".to_string(),
            actual_provider: "CPUExecutionProvider".to_string(),
            outcome: CapabilityOutcome::Supported,
            browser_user_agent: None,
            adapter_vendor: None,
            adapter_architecture: None,
            adapter_description: None,
            is_software_renderer: false,
            hardware_accelerated_verified: false,
            wasm_simd_supported: false,
            cross_origin_isolated: false,
            threading_supported: true,
            max_buffer_size_bytes: None,
            max_storage_buffer_binding_size_bytes: None,
            failure_reason: None,
            fallback_from: None,
        }
    }

    pub fn validate(&self) -> Result<(), CryptolensError> {
        if self.schema_version != RUNTIME_CAPABILITY_SCHEMA_VERSION {
            return Err(CryptolensError::PolicyViolation(
                "invalid runtime capability schema_version".into(),
            ));
        }
        if self.requested_provider.trim().is_empty() || self.actual_provider.trim().is_empty() {
            return Err(CryptolensError::PolicyViolation(
                "requested_provider and actual_provider must be non-empty".into(),
            ));
        }
        if self.is_software_renderer && self.hardware_accelerated_verified {
            return Err(CryptolensError::PolicyViolation(
                "software renderer (e.g. SwiftShader) cannot claim hardware_accelerated_verified"
                    .into(),
            ));
        }
        if self.hardware_accelerated_verified && !self.backend.is_gpu_backend() {
            return Err(CryptolensError::PolicyViolation(
                "CPU/WASM backend cannot claim hardware_accelerated_verified".into(),
            ));
        }
        if self.hardware_accelerated_verified
            && self.outcome != CapabilityOutcome::SuccessfulExecution
        {
            return Err(CryptolensError::PolicyViolation(
                "GPU availability alone cannot claim hardware_accelerated_verified without successful execution".into(),
            ));
        }
        if self.backend == ExecutionBackend::Webgpu
            && self.outcome == CapabilityOutcome::SuccessfulExecution
            && !self.actual_provider.to_ascii_lowercase().contains("webgpu")
            && self.fallback_from.is_none()
        {
            return Err(CryptolensError::PolicyViolation(
                "webgpu capability reporting non-webgpu actual_provider must declare fallback_from"
                    .into(),
            ));
        }
        let low_desc = self
            .adapter_description
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let low_arch = self
            .adapter_architecture
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let low_vendor = self
            .adapter_vendor
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let combined = format!("{low_vendor} {low_arch} {low_desc}");
        if (combined.contains("swiftshader")
            || combined.contains("microsoft basic render")
            || combined.contains("llvmpipe")
            || low_arch == "warp"
            || (low_vendor == "microsoft" && (low_desc.is_empty() || low_desc.contains("warp"))))
            && !self.is_software_renderer
        {
            return Err(CryptolensError::PolicyViolation(
                "Software/WARP/SwiftShader WebGPU adapter must set is_software_renderer=true"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swiftshader_cannot_masquerade_as_hardware_gpu() {
        let mut rec = RuntimeCapabilityRecord::native_cpu_default();
        rec.backend = ExecutionBackend::Webgpu;
        rec.requested_provider = "webgpu".into();
        rec.actual_provider = "webgpu".into();
        rec.outcome = CapabilityOutcome::SuccessfulExecution;
        rec.adapter_description = Some("Google SwiftShader Vulkan".into());
        rec.is_software_renderer = false;
        rec.hardware_accelerated_verified = true;
        assert!(rec.validate().is_err());
    }

    #[test]
    fn software_renderer_flag_alone_blocks_verified_hw() {
        let mut rec = RuntimeCapabilityRecord::native_cpu_default();
        rec.backend = ExecutionBackend::Webgpu;
        rec.requested_provider = "webgpu".into();
        rec.actual_provider = "webgpu".into();
        rec.outcome = CapabilityOutcome::SuccessfulExecution;
        rec.is_software_renderer = true;
        rec.hardware_accelerated_verified = true;
        assert!(rec.validate().is_err());
    }

    #[test]
    fn gpu_availability_without_execution_cannot_claim_verified() {
        let mut rec = RuntimeCapabilityRecord::native_cpu_default();
        rec.backend = ExecutionBackend::Webgpu;
        rec.requested_provider = "webgpu".into();
        rec.actual_provider = "webgpu".into();
        rec.outcome = CapabilityOutcome::Supported;
        rec.hardware_accelerated_verified = true;
        assert!(rec.validate().is_err());
    }

    #[test]
    fn valid_webgpu_successful_execution_validates() {
        let mut rec = RuntimeCapabilityRecord::native_cpu_default();
        rec.backend = ExecutionBackend::Webgpu;
        rec.requested_provider = "webgpu".into();
        rec.actual_provider = "webgpu".into();
        rec.outcome = CapabilityOutcome::SuccessfulExecution;
        rec.adapter_vendor = Some("nvidia".into());
        rec.adapter_description = Some("NVIDIA GeForce RTX 3050 Laptop GPU".into());
        rec.is_software_renderer = false;
        rec.hardware_accelerated_verified = true;
        rec.wasm_simd_supported = true;
        rec.max_buffer_size_bytes = Some(268_435_456);
        assert!(rec.validate().is_ok());
    }
}
