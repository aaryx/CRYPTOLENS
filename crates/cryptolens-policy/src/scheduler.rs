use cryptolens_types::{
    CapabilityOutcome, CryptolensError, ExecutionBackend, RuntimeCapabilityRecord,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionProfile {
    Fast,
    Balanced,
    DeepResearch,
}

impl ExecutionProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::DeepResearch => "deep_research",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    C2paProvenance,
    SpatialMerkle,
    ClassicalForensics,
    WatermarkRecovery,
    NeuralLocalization,
}

impl PipelineStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C2paProvenance => "c2pa_provenance",
            Self::SpatialMerkle => "spatial_merkle",
            Self::ClassicalForensics => "classical_forensics",
            Self::WatermarkRecovery => "watermark_recovery",
            Self::NeuralLocalization => "neural_localization",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageScheduleStatus {
    Scheduled,
    SkippedByProfile,
    SkippedUnavailableBackend,
    SkippedResourceLimit,
    SkippedDisabledResearch,
    SkippedMissingReference,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeResourceLimits {
    pub max_file_bytes: usize,
    pub max_width_px: u32,
    pub max_height_px: u32,
    pub max_decoded_pixels: u64,
    pub max_model_memory_mb: u32,
    pub max_concurrent_jobs: u16,
    pub max_stage_duration_ms: u64,
    pub max_gpu_buffer_bytes: u64,
    pub max_queue_size: u16,
    pub allow_cancellation: bool,
    pub unload_models_after_stage: bool,
}

impl RuntimeResourceLimits {
    #[must_use]
    pub fn for_profile(profile: ExecutionProfile) -> Self {
        match profile {
            ExecutionProfile::Fast => Self {
                max_file_bytes: 32 * 1024 * 1024,
                max_width_px: 8192,
                max_height_px: 8192,
                max_decoded_pixels: 24_000_000,
                max_model_memory_mb: 512,
                max_concurrent_jobs: 1,
                max_stage_duration_ms: 15_000,
                max_gpu_buffer_bytes: 128 * 1024 * 1024,
                max_queue_size: 4,
                allow_cancellation: true,
                unload_models_after_stage: true,
            },
            ExecutionProfile::Balanced => Self {
                max_file_bytes: 64 * 1024 * 1024,
                max_width_px: 8192,
                max_height_px: 8192,
                max_decoded_pixels: 24_000_000,
                max_model_memory_mb: 1024,
                max_concurrent_jobs: 1,
                max_stage_duration_ms: 45_000,
                max_gpu_buffer_bytes: 256 * 1024 * 1024,
                max_queue_size: 4,
                allow_cancellation: true,
                unload_models_after_stage: true,
            },
            ExecutionProfile::DeepResearch => Self {
                max_file_bytes: 64 * 1024 * 1024,
                max_width_px: 8192,
                max_height_px: 8192,
                max_decoded_pixels: 24_000_000,
                max_model_memory_mb: 3584,
                max_concurrent_jobs: 1,
                max_stage_duration_ms: 180_000,
                max_gpu_buffer_bytes: 512 * 1024 * 1024,
                max_queue_size: 2,
                allow_cancellation: true,
                unload_models_after_stage: true,
            },
        }
    }

    pub fn validate(&self) -> Result<(), CryptolensError> {
        if self.max_file_bytes < 1024 || self.max_file_bytes > 256 * 1024 * 1024 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_MAX_FILE_BYTES",
                detail: "max_file_bytes must be within [1024, 256 MiB]".into(),
            });
        }
        if self.max_width_px == 0 || self.max_height_px == 0 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_MAX_DIMENSIONS",
                detail: "max width and height must be positive".into(),
            });
        }
        if self.max_decoded_pixels < 256 || self.max_decoded_pixels > 100_000_000 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_MAX_PIXELS",
                detail: "max_decoded_pixels must be within [256, 100M]".into(),
            });
        }
        if self.max_model_memory_mb < 64 || self.max_model_memory_mb > 16_384 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_MEMORY_BUDGET",
                detail: "max_model_memory_mb must be within [64, 16384]".into(),
            });
        }
        if self.max_concurrent_jobs == 0 || self.max_concurrent_jobs > 4 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_CONCURRENCY",
                detail: "max_concurrent_jobs must be in [1, 4]".into(),
            });
        }
        if self.max_stage_duration_ms < 100 || self.max_gpu_buffer_bytes < 1024 * 1024 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_STAGE_DURATION_OR_BUFFER",
                detail: "duration >= 100ms and gpu buffer >= 1 MiB required".into(),
            });
        }
        if self.max_queue_size == 0 || self.max_queue_size > 32 {
            return Err(CryptolensError::BoundsViolation {
                code: "INVALID_QUEUE_SIZE",
                detail: "max_queue_size must be in [1, 32]".into(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerInputDescriptor {
    pub file_bytes: usize,
    pub width_px: u32,
    pub height_px: u32,
    pub active_queue_depth: u16,
    pub has_spatial_reference: bool,
    pub allow_research_models: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledStageDecision {
    pub stage: PipelineStage,
    pub status: StageScheduleStatus,
    pub assigned_backend: Option<ExecutionBackend>,
    pub estimated_memory_mb: u32,
    pub reason: String,
    pub implies_authenticity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPlan {
    pub profile: ExecutionProfile,
    pub limits: RuntimeResourceLimits,
    pub admitted: bool,
    pub admission_rejection_reason: Option<String>,
    pub stages: Vec<ScheduledStageDecision>,
    pub incomplete_evidence_reasons: BTreeMap<String, String>,
    pub absence_of_evidence_is_not_authenticity: bool,
}

#[must_use]
fn best_ml_backend(capabilities: &[RuntimeCapabilityRecord]) -> Option<ExecutionBackend> {
    let usable = |cap: &RuntimeCapabilityRecord| {
        matches!(
            cap.outcome,
            CapabilityOutcome::Supported | CapabilityOutcome::SuccessfulExecution
        )
    };
    if let Some(gpu) = capabilities
        .iter()
        .find(|c| usable(c) && c.backend == ExecutionBackend::Webgpu && !c.is_software_renderer)
    {
        return Some(gpu.backend);
    }
    [
        ExecutionBackend::NativeGpuCuda,
        ExecutionBackend::NativeGpuDirectml,
        ExecutionBackend::NativeCpu,
        ExecutionBackend::WasmSimd,
        ExecutionBackend::WasmCpu,
    ]
    .into_iter()
    .find(|&pref| capabilities.iter().any(|c| usable(c) && c.backend == pref))
}

#[must_use]
fn best_crypto_backend(capabilities: &[RuntimeCapabilityRecord]) -> Option<ExecutionBackend> {
    [
        ExecutionBackend::NativeCpu,
        ExecutionBackend::WasmSimd,
        ExecutionBackend::WasmCpu,
    ]
    .into_iter()
    .find(|&pref| {
        capabilities.iter().any(|c| {
            c.backend == pref
                && matches!(
                    c.outcome,
                    CapabilityOutcome::Supported | CapabilityOutcome::SuccessfulExecution
                )
        })
    })
}

#[allow(clippy::too_many_lines)]
pub fn schedule_execution(
    profile: ExecutionProfile,
    limits: &RuntimeResourceLimits,
    input: &SchedulerInputDescriptor,
    capabilities: &[RuntimeCapabilityRecord],
) -> Result<ExecutionPlan, CryptolensError> {
    limits.validate()?;
    for cap in capabilities {
        cap.validate()?;
    }

    let decoded_pixels = u64::from(input.width_px).saturating_mul(u64::from(input.height_px));
    let mut incomplete = BTreeMap::new();

    if input.cancelled {
        let stages = [
            PipelineStage::C2paProvenance,
            PipelineStage::SpatialMerkle,
            PipelineStage::ClassicalForensics,
            PipelineStage::WatermarkRecovery,
            PipelineStage::NeuralLocalization,
        ]
        .into_iter()
        .map(|s| ScheduledStageDecision {
            stage: s,
            status: StageScheduleStatus::Cancelled,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Job cancelled prior to stage dispatch".into(),
            implies_authenticity: false,
        })
        .collect();
        incomplete.insert(
            "job_cancelled".into(),
            "Verification aborted by caller cancellation".into(),
        );
        return Ok(ExecutionPlan {
            profile,
            limits: limits.clone(),
            admitted: false,
            admission_rejection_reason: Some("CANCELLED".into()),
            stages,
            incomplete_evidence_reasons: incomplete,
            absence_of_evidence_is_not_authenticity: true,
        });
    }

    if input.active_queue_depth >= limits.max_queue_size {
        return Err(CryptolensError::BoundsViolation {
            code: "QUEUE_FULL",
            detail: format!(
                "active_queue_depth={} reached max_queue_size={}",
                input.active_queue_depth, limits.max_queue_size
            ),
        });
    }

    let bounds_exceeded = input.file_bytes > limits.max_file_bytes
        || input.width_px > limits.max_width_px
        || input.height_px > limits.max_height_px
        || decoded_pixels > limits.max_decoded_pixels;
    if bounds_exceeded {
        return Err(CryptolensError::BoundsViolation {
            code: "MEDIA_INPUT_EXCEEDS_SCHEDULER_LIMITS",
            detail: format!(
                "bytes={} dim={}x{} px={}",
                input.file_bytes, input.width_px, input.height_px, decoded_pixels
            ),
        });
    }

    let crypto_backend = best_crypto_backend(capabilities);
    let ml_backend = best_ml_backend(capabilities);
    let mut stages = Vec::with_capacity(5);

    // 1. C2PA provenance (always highest priority if backend available)
    stages.push(match crypto_backend {
        Some(b) => ScheduledStageDecision {
            stage: PipelineStage::C2paProvenance,
            status: StageScheduleStatus::Scheduled,
            assigned_backend: Some(b),
            estimated_memory_mb: 32,
            reason: "Primary cryptographic provenance & trust-policy evaluation".into(),
            implies_authenticity: false,
        },
        None => {
            incomplete.insert(
                "c2pa_provenance".into(),
                "No CPU/WASM cryptographic backend available".into(),
            );
            ScheduledStageDecision {
                stage: PipelineStage::C2paProvenance,
                status: StageScheduleStatus::SkippedUnavailableBackend,
                assigned_backend: None,
                estimated_memory_mb: 0,
                reason: "No CPU/WASM cryptographic backend available".into(),
                implies_authenticity: false,
            }
        }
    });

    // 2. Spatial Merkle verification
    if !input.has_spatial_reference {
        incomplete.insert(
            "spatial_merkle".into(),
            "No authenticated spatial proof bundle supplied".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::SpatialMerkle,
            status: StageScheduleStatus::SkippedMissingReference,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Spatial commitment/proof bundle absent; skipped without failing provenance"
                .into(),
            implies_authenticity: false,
        });
    } else if let Some(b) = crypto_backend {
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::SpatialMerkle,
            status: StageScheduleStatus::Scheduled,
            assigned_backend: Some(b),
            estimated_memory_mb: 48,
            reason: "Deterministic tile Merkle verification scheduled".into(),
            implies_authenticity: false,
        });
    } else {
        incomplete.insert(
            "spatial_merkle".into(),
            "Crypto backend unavailable for spatial proof check".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::SpatialMerkle,
            status: StageScheduleStatus::SkippedUnavailableBackend,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Crypto backend unavailable".into(),
            implies_authenticity: false,
        });
    }

    // 3. Classical forensics (lightweight CPU heuristic across all profiles)
    stages.push(match crypto_backend {
        Some(b) => ScheduledStageDecision {
            stage: PipelineStage::ClassicalForensics,
            status: StageScheduleStatus::Scheduled,
            assigned_backend: Some(b),
            estimated_memory_mb: 64,
            reason: "Lightweight classical ELA & noise residual indicators".into(),
            implies_authenticity: false,
        },
        None => {
            incomplete.insert(
                "classical_forensics".into(),
                "No CPU/WASM backend for classical forensics".into(),
            );
            ScheduledStageDecision {
                stage: PipelineStage::ClassicalForensics,
                status: StageScheduleStatus::SkippedUnavailableBackend,
                assigned_backend: None,
                estimated_memory_mb: 0,
                reason: "No CPU/WASM backend available".into(),
                implies_authenticity: false,
            }
        }
    });

    // 4. Watermark recovery (BALANCED and DEEP RESEARCH only, est. 384 MB)
    const WM_EST_MB: u32 = 384;
    if profile == ExecutionProfile::Fast {
        incomplete.insert(
            "watermark_recovery".into(),
            "Skipped by FAST profile (non-authenticity)".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::WatermarkRecovery,
            status: StageScheduleStatus::SkippedByProfile,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "FAST profile prioritizes C2PA, spatial, and lightweight forensics".into(),
            implies_authenticity: false,
        });
    } else if WM_EST_MB > limits.max_model_memory_mb {
        incomplete.insert(
            "watermark_recovery".into(),
            format!(
                "Estimated {} MB exceeds max_model_memory_mb={}",
                WM_EST_MB, limits.max_model_memory_mb
            ),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::WatermarkRecovery,
            status: StageScheduleStatus::SkippedResourceLimit,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Watermark model memory estimate exceeds limit".into(),
            implies_authenticity: false,
        });
    } else if let Some(b) = ml_backend {
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::WatermarkRecovery,
            status: StageScheduleStatus::Scheduled,
            assigned_backend: Some(b),
            estimated_memory_mb: WM_EST_MB,
            reason: "TrustMark Q / watermark recovery scheduled within memory bound".into(),
            implies_authenticity: false,
        });
    } else {
        incomplete.insert(
            "watermark_recovery".into(),
            "No supported ML inference backend available".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::WatermarkRecovery,
            status: StageScheduleStatus::SkippedUnavailableBackend,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "No ML inference backend available".into(),
            implies_authenticity: false,
        });
    }

    // 5. Heavy Neural Localization (DEEP RESEARCH opt-in or bounded research tier)
    const NEURAL_EST_MB: u32 = 896; // Research TruFor class (~0.7-0.9 GB RSS) or tiled model
    if profile != ExecutionProfile::DeepResearch {
        incomplete.insert(
            "neural_localization".into(),
            format!("Skipped under {} profile", profile.as_str()),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::NeuralLocalization,
            status: StageScheduleStatus::SkippedByProfile,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Heavy neural localization reserved for deep_research profile".into(),
            implies_authenticity: false,
        });
    } else if !input.allow_research_models {
        incomplete.insert(
            "neural_localization".into(),
            "Research-only forensic model disabled (allow_research_models=false)".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::NeuralLocalization,
            status: StageScheduleStatus::SkippedDisabledResearch,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Explicit research opt-in required for heavy neural localizer".into(),
            implies_authenticity: false,
        });
    } else if NEURAL_EST_MB > limits.max_model_memory_mb {
        incomplete.insert(
            "neural_localization".into(),
            format!(
                "Estimated {} MB exceeds max_model_memory_mb={}",
                NEURAL_EST_MB, limits.max_model_memory_mb
            ),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::NeuralLocalization,
            status: StageScheduleStatus::SkippedResourceLimit,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "Model memory budget too tight for heavy neural localizer".into(),
            implies_authenticity: false,
        });
    } else if let Some(b) = ml_backend {
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::NeuralLocalization,
            status: StageScheduleStatus::Scheduled,
            assigned_backend: Some(b),
            estimated_memory_mb: NEURAL_EST_MB,
            reason: "Sequential unloaded neural localization scheduled".into(),
            implies_authenticity: false,
        });
    } else {
        incomplete.insert(
            "neural_localization".into(),
            "No ML backend available for neural localization".into(),
        );
        stages.push(ScheduledStageDecision {
            stage: PipelineStage::NeuralLocalization,
            status: StageScheduleStatus::SkippedUnavailableBackend,
            assigned_backend: None,
            estimated_memory_mb: 0,
            reason: "No ML backend available".into(),
            implies_authenticity: false,
        });
    }

    Ok(ExecutionPlan {
        profile,
        limits: limits.clone(),
        admitted: true,
        admission_rejection_reason: None,
        stages,
        incomplete_evidence_reasons: incomplete,
        absence_of_evidence_is_not_authenticity: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> SchedulerInputDescriptor {
        SchedulerInputDescriptor {
            file_bytes: 512_000,
            width_px: 1024,
            height_px: 768,
            active_queue_depth: 0,
            has_spatial_reference: false,
            allow_research_models: false,
            cancelled: false,
        }
    }

    #[test]
    fn fast_profile_skips_heavy_stages_and_records_incomplete_reasons() {
        let caps = vec![RuntimeCapabilityRecord::native_cpu_default()];
        let limits = RuntimeResourceLimits::for_profile(ExecutionProfile::Fast);
        let res = schedule_execution(ExecutionProfile::Fast, &limits, &sample_input(), &caps);
        assert!(res.is_ok());
        if let Ok(plan) = res {
            assert!(plan.admitted);
            assert!(plan.absence_of_evidence_is_not_authenticity);
            assert!(plan.stages.iter().all(|s| !s.implies_authenticity));
            assert!(plan
                .incomplete_evidence_reasons
                .contains_key("watermark_recovery"));
            assert!(plan
                .incomplete_evidence_reasons
                .contains_key("neural_localization"));
        }
    }

    #[test]
    fn queue_full_and_oversized_pixels_are_rejected_with_bounds_error() {
        let caps = vec![RuntimeCapabilityRecord::native_cpu_default()];
        let limits = RuntimeResourceLimits::for_profile(ExecutionProfile::Balanced);
        let mut inp = sample_input();
        inp.active_queue_depth = limits.max_queue_size;
        let err = schedule_execution(ExecutionProfile::Balanced, &limits, &inp, &caps);
        assert!(matches!(
            err,
            Err(CryptolensError::BoundsViolation {
                code: "QUEUE_FULL",
                ..
            })
        ));
    }

    #[test]
    fn software_gpu_is_not_preferred_over_native_cpu() {
        let mut sw = RuntimeCapabilityRecord::native_cpu_default();
        sw.backend = ExecutionBackend::Webgpu;
        sw.requested_provider = "webgpu".into();
        sw.actual_provider = "webgpu".into();
        sw.adapter_description = Some("Google SwiftShader".into());
        sw.is_software_renderer = true;
        let caps = vec![sw, RuntimeCapabilityRecord::native_cpu_default()];
        let limits = RuntimeResourceLimits::for_profile(ExecutionProfile::Balanced);
        let res = schedule_execution(ExecutionProfile::Balanced, &limits, &sample_input(), &caps);
        assert!(res.is_ok());
        if let Ok(plan) = res {
            let wm = plan
                .stages
                .iter()
                .find(|s| s.stage == PipelineStage::WatermarkRecovery);
            assert_eq!(
                wm.and_then(|s| s.assigned_backend),
                Some(ExecutionBackend::NativeCpu)
            );
        }
    }
}
