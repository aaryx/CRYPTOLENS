"""M08-T06: Resource-bounded multi-profile runtime scheduler."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from .capabilities import CapabilityOutcome, ExecutionBackend, RuntimeCapabilityRecord


class SchedulerBoundsError(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class ExecutionProfile(StrEnum):
    FAST = "fast"
    BALANCED = "balanced"
    DEEP_RESEARCH = "deep_research"


class PipelineStage(StrEnum):
    C2PA_PROVENANCE = "c2pa_provenance"
    SPATIAL_MERKLE = "spatial_merkle"
    CLASSICAL_FORENSICS = "classical_forensics"
    WATERMARK_RECOVERY = "watermark_recovery"
    NEURAL_LOCALIZATION = "neural_localization"


class StageScheduleStatus(StrEnum):
    SCHEDULED = "scheduled"
    SKIPPED_BY_PROFILE = "skipped_by_profile"
    SKIPPED_UNAVAILABLE_BACKEND = "skipped_unavailable_backend"
    SKIPPED_RESOURCE_LIMIT = "skipped_resource_limit"
    SKIPPED_DISABLED_RESEARCH = "skipped_disabled_research"
    SKIPPED_MISSING_REFERENCE = "skipped_missing_reference"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class RuntimeResourceLimits:
    max_file_bytes: int
    max_width_px: int
    max_height_px: int
    max_decoded_pixels: int
    max_model_memory_mb: int
    max_concurrent_jobs: int
    max_stage_duration_ms: int
    max_gpu_buffer_bytes: int
    max_queue_size: int
    allow_cancellation: bool = True
    unload_models_after_stage: bool = True

    @classmethod
    def for_profile(cls, profile: ExecutionProfile) -> "RuntimeResourceLimits":
        if profile == ExecutionProfile.FAST:
            return cls(
                max_file_bytes=32 * 1024 * 1024,
                max_width_px=8192,
                max_height_px=8192,
                max_decoded_pixels=24_000_000,
                max_model_memory_mb=512,
                max_concurrent_jobs=1,
                max_stage_duration_ms=15_000,
                max_gpu_buffer_bytes=128 * 1024 * 1024,
                max_queue_size=4,
            )
        if profile == ExecutionProfile.BALANCED:
            return cls(
                max_file_bytes=64 * 1024 * 1024,
                max_width_px=8192,
                max_height_px=8192,
                max_decoded_pixels=24_000_000,
                max_model_memory_mb=1024,
                max_concurrent_jobs=1,
                max_stage_duration_ms=45_000,
                max_gpu_buffer_bytes=256 * 1024 * 1024,
                max_queue_size=4,
            )
        return cls(
            max_file_bytes=64 * 1024 * 1024,
            max_width_px=8192,
            max_height_px=8192,
            max_decoded_pixels=24_000_000,
            max_model_memory_mb=3584,
            max_concurrent_jobs=1,
            max_stage_duration_ms=180_000,
            max_gpu_buffer_bytes=512 * 1024 * 1024,
            max_queue_size=2,
        )

    def validate(self) -> None:
        if self.max_file_bytes < 1024 or self.max_file_bytes > 256 * 1024 * 1024:
            raise SchedulerBoundsError("INVALID_MAX_FILE_BYTES", "max_file_bytes out of [1024, 256 MiB]")
        if self.max_width_px <= 0 or self.max_height_px <= 0:
            raise SchedulerBoundsError("INVALID_MAX_DIMENSIONS", "max dimensions must be positive")
        if self.max_decoded_pixels < 256 or self.max_decoded_pixels > 100_000_000:
            raise SchedulerBoundsError("INVALID_MAX_PIXELS", "max_decoded_pixels out of [256, 100M]")
        if self.max_model_memory_mb < 64 or self.max_model_memory_mb > 16_384:
            raise SchedulerBoundsError("INVALID_MEMORY_BUDGET", "max_model_memory_mb out of [64, 16384]")
        if self.max_concurrent_jobs <= 0 or self.max_concurrent_jobs > 4:
            raise SchedulerBoundsError("INVALID_CONCURRENCY", "max_concurrent_jobs must be in [1, 4]")
        if self.max_stage_duration_ms < 100 or self.max_gpu_buffer_bytes < 1024 * 1024:
            raise SchedulerBoundsError(
                "INVALID_STAGE_DURATION_OR_BUFFER",
                "duration >= 100ms and gpu buffer >= 1 MiB required",
            )
        if self.max_queue_size <= 0 or self.max_queue_size > 32:
            raise SchedulerBoundsError("INVALID_QUEUE_SIZE", "max_queue_size must be in [1, 32]")


@dataclass(frozen=True)
class SchedulerInputDescriptor:
    file_bytes: int
    width_px: int
    height_px: int
    active_queue_depth: int = 0
    has_spatial_reference: bool = False
    allow_research_models: bool = False
    cancelled: bool = False


@dataclass(frozen=True)
class ScheduledStageDecision:
    stage: PipelineStage
    status: StageScheduleStatus
    assigned_backend: ExecutionBackend | None
    estimated_memory_mb: int
    reason: str
    implies_authenticity: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": str(self.stage.value),
            "status": str(self.status.value),
            "assigned_backend": str(self.assigned_backend.value) if self.assigned_backend else None,
            "estimated_memory_mb": int(self.estimated_memory_mb),
            "reason": self.reason,
            "implies_authenticity": False,
        }


@dataclass(frozen=True)
class ExecutionPlan:
    profile: ExecutionProfile
    limits: RuntimeResourceLimits
    admitted: bool
    admission_rejection_reason: str | None
    stages: tuple[ScheduledStageDecision, ...]
    incomplete_evidence_reasons: dict[str, str]
    absence_of_evidence_is_not_authenticity: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": str(self.profile.value),
            "limits": asdict(self.limits),
            "admitted": self.admitted,
            "admission_rejection_reason": self.admission_rejection_reason,
            "stages": [s.to_dict() for s in self.stages],
            "incomplete_evidence_reasons": dict(sorted(self.incomplete_evidence_reasons.items())),
            "absence_of_evidence_is_not_authenticity": True,
        }


def _best_ml_backend(capabilities: list[RuntimeCapabilityRecord]) -> ExecutionBackend | None:
    usable = {CapabilityOutcome.SUPPORTED, CapabilityOutcome.SUCCESSFUL_EXECUTION}
    for c in capabilities:
        if c.outcome in usable and c.backend == ExecutionBackend.WEBGPU and not c.is_software_renderer:
            return c.backend
    for pref in (
        ExecutionBackend.NATIVE_GPU_CUDA,
        ExecutionBackend.NATIVE_GPU_DIRECTML,
        ExecutionBackend.NATIVE_CPU,
        ExecutionBackend.WASM_SIMD,
        ExecutionBackend.WASM_CPU,
    ):
        if any(c.outcome in usable and c.backend == pref for c in capabilities):
            return pref
    return None


def _best_crypto_backend(capabilities: list[RuntimeCapabilityRecord]) -> ExecutionBackend | None:
    usable = {CapabilityOutcome.SUPPORTED, CapabilityOutcome.SUCCESSFUL_EXECUTION}
    for pref in (
        ExecutionBackend.NATIVE_CPU,
        ExecutionBackend.WASM_SIMD,
        ExecutionBackend.WASM_CPU,
    ):
        if any(c.outcome in usable and c.backend == pref for c in capabilities):
            return pref
    return None


def schedule_execution(
    profile: ExecutionProfile,
    limits: RuntimeResourceLimits,
    inp: SchedulerInputDescriptor,
    capabilities: list[RuntimeCapabilityRecord],
) -> ExecutionPlan:
    limits.validate()
    for cap in capabilities:
        cap.validate()

    if inp.cancelled:
        cancelled_stages = tuple(
            ScheduledStageDecision(
                stage=s,
                status=StageScheduleStatus.CANCELLED,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Job cancelled prior to stage dispatch",
            )
            for s in (
                PipelineStage.C2PA_PROVENANCE,
                PipelineStage.SPATIAL_MERKLE,
                PipelineStage.CLASSICAL_FORENSICS,
                PipelineStage.WATERMARK_RECOVERY,
                PipelineStage.NEURAL_LOCALIZATION,
            )
        )
        return ExecutionPlan(
            profile=profile,
            limits=limits,
            admitted=False,
            admission_rejection_reason="CANCELLED",
            stages=cancelled_stages,
            incomplete_evidence_reasons={"job_cancelled": "Verification aborted by caller cancellation"},
        )

    if inp.active_queue_depth >= limits.max_queue_size:
        raise SchedulerBoundsError(
            "QUEUE_FULL",
            f"active_queue_depth={inp.active_queue_depth} reached max_queue_size={limits.max_queue_size}",
        )

    decoded_pixels = int(inp.width_px) * int(inp.height_px)
    if (
        inp.file_bytes > limits.max_file_bytes
        or inp.width_px > limits.max_width_px
        or inp.height_px > limits.max_height_px
        or decoded_pixels > limits.max_decoded_pixels
    ):
        raise SchedulerBoundsError(
            "MEDIA_INPUT_EXCEEDS_SCHEDULER_LIMITS",
            f"bytes={inp.file_bytes} dim={inp.width_px}x{inp.height_px} px={decoded_pixels}",
        )

    crypto_backend = _best_crypto_backend(capabilities)
    ml_backend = _best_ml_backend(capabilities)
    incomplete: dict[str, str] = {}
    stages: list[ScheduledStageDecision] = []

    if crypto_backend is not None:
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.C2PA_PROVENANCE,
                status=StageScheduleStatus.SCHEDULED,
                assigned_backend=crypto_backend,
                estimated_memory_mb=32,
                reason="Primary cryptographic provenance & trust-policy evaluation",
            )
        )
    else:
        incomplete["c2pa_provenance"] = "No CPU/WASM cryptographic backend available"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.C2PA_PROVENANCE,
                status=StageScheduleStatus.SKIPPED_UNAVAILABLE_BACKEND,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="No CPU/WASM cryptographic backend available",
            )
        )

    if not inp.has_spatial_reference:
        incomplete["spatial_merkle"] = "No authenticated spatial proof bundle supplied"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.SPATIAL_MERKLE,
                status=StageScheduleStatus.SKIPPED_MISSING_REFERENCE,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Spatial commitment/proof bundle absent; skipped without failing provenance",
            )
        )
    elif crypto_backend is not None:
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.SPATIAL_MERKLE,
                status=StageScheduleStatus.SCHEDULED,
                assigned_backend=crypto_backend,
                estimated_memory_mb=48,
                reason="Deterministic tile Merkle verification scheduled",
            )
        )
    else:
        incomplete["spatial_merkle"] = "Crypto backend unavailable for spatial proof check"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.SPATIAL_MERKLE,
                status=StageScheduleStatus.SKIPPED_UNAVAILABLE_BACKEND,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Crypto backend unavailable",
            )
        )

    if crypto_backend is not None:
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.CLASSICAL_FORENSICS,
                status=StageScheduleStatus.SCHEDULED,
                assigned_backend=crypto_backend,
                estimated_memory_mb=64,
                reason="Lightweight classical ELA & noise residual indicators",
            )
        )
    else:
        incomplete["classical_forensics"] = "No CPU/WASM backend for classical forensics"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.CLASSICAL_FORENSICS,
                status=StageScheduleStatus.SKIPPED_UNAVAILABLE_BACKEND,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="No CPU/WASM backend available",
            )
        )

    wm_est_mb = 384
    if profile == ExecutionProfile.FAST:
        incomplete["watermark_recovery"] = "Skipped by FAST profile (non-authenticity)"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.WATERMARK_RECOVERY,
                status=StageScheduleStatus.SKIPPED_BY_PROFILE,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="FAST profile prioritizes C2PA, spatial, and lightweight forensics",
            )
        )
    elif wm_est_mb > limits.max_model_memory_mb:
        incomplete["watermark_recovery"] = (
            f"Estimated {wm_est_mb} MB exceeds max_model_memory_mb={limits.max_model_memory_mb}"
        )
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.WATERMARK_RECOVERY,
                status=StageScheduleStatus.SKIPPED_RESOURCE_LIMIT,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Watermark model memory estimate exceeds limit",
            )
        )
    elif ml_backend is not None:
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.WATERMARK_RECOVERY,
                status=StageScheduleStatus.SCHEDULED,
                assigned_backend=ml_backend,
                estimated_memory_mb=wm_est_mb,
                reason="TrustMark Q / watermark recovery scheduled within memory bound",
            )
        )
    else:
        incomplete["watermark_recovery"] = "No supported ML inference backend available"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.WATERMARK_RECOVERY,
                status=StageScheduleStatus.SKIPPED_UNAVAILABLE_BACKEND,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="No ML inference backend available",
            )
        )

    neural_est_mb = 896
    if profile != ExecutionProfile.DEEP_RESEARCH:
        incomplete["neural_localization"] = f"Skipped under {profile.value} profile"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.NEURAL_LOCALIZATION,
                status=StageScheduleStatus.SKIPPED_BY_PROFILE,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Heavy neural localization reserved for deep_research profile",
            )
        )
    elif not inp.allow_research_models:
        incomplete["neural_localization"] = "Research-only forensic model disabled (allow_research_models=false)"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.NEURAL_LOCALIZATION,
                status=StageScheduleStatus.SKIPPED_DISABLED_RESEARCH,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Explicit research opt-in required for heavy neural localizer",
            )
        )
    elif neural_est_mb > limits.max_model_memory_mb:
        incomplete["neural_localization"] = (
            f"Estimated {neural_est_mb} MB exceeds max_model_memory_mb={limits.max_model_memory_mb}"
        )
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.NEURAL_LOCALIZATION,
                status=StageScheduleStatus.SKIPPED_RESOURCE_LIMIT,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="Model memory budget too tight for heavy neural localizer",
            )
        )
    elif ml_backend is not None:
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.NEURAL_LOCALIZATION,
                status=StageScheduleStatus.SCHEDULED,
                assigned_backend=ml_backend,
                estimated_memory_mb=neural_est_mb,
                reason="Sequential unloaded neural localization scheduled",
            )
        )
    else:
        incomplete["neural_localization"] = "No ML backend available for neural localization"
        stages.append(
            ScheduledStageDecision(
                stage=PipelineStage.NEURAL_LOCALIZATION,
                status=StageScheduleStatus.SKIPPED_UNAVAILABLE_BACKEND,
                assigned_backend=None,
                estimated_memory_mb=0,
                reason="No ML backend available",
            )
        )

    return ExecutionPlan(
        profile=profile,
        limits=limits,
        admitted=True,
        admission_rejection_reason=None,
        stages=tuple(stages),
        incomplete_evidence_reasons=incomplete,
    )
