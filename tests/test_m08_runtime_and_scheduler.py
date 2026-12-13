"""M08-T05 & M08-T06: Runtime capability checks, scheduler limits, and Rust-Python differential parity."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

from cryptolens_ref.runtime import (
    CapabilityOutcome,
    ExecutionBackend,
    ExecutionProfile,
    PipelineStage,
    RuntimeCapabilityRecord,
    RuntimeResourceLimits,
    SchedulerBoundsError,
    SchedulerInputDescriptor,
    StageScheduleStatus,
    probe_local_python_capabilities,
    schedule_execution,
)
from cryptolens_ref.serialization import canonical_json

ROOT = Path(__file__).resolve().parents[1]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"


def _rust_cli() -> Path:
    rel = ROOT / "target" / "release" / _EXE
    dbg = ROOT / "target" / "debug" / _EXE
    return rel if rel.exists() else dbg


def test_capability_schema_and_anti_spoofing_invariants() -> None:
    cap_schema = json.loads((ROOT / "schemas" / "runtime-capability.v1.schema.json").read_text(encoding="utf-8"))
    for c in probe_local_python_capabilities():
        d = c.to_dict()
        jsonschema.validate(d, cap_schema)

    # Software renderer masquerading as HW GPU must raise ValueError
    bad_sw = RuntimeCapabilityRecord(
        backend=ExecutionBackend.WEBGPU,
        requested_provider="webgpu",
        actual_provider="webgpu",
        outcome=CapabilityOutcome.SUCCESSFUL_EXECUTION,
        adapter_description="Google SwiftShader Vulkan",
        is_software_renderer=False,
        hardware_accelerated_verified=True,
    )
    with pytest.raises(ValueError, match="SwiftShader"):
        bad_sw.validate()

    # Availability alone without successful inference execution must fail validation
    avail_only = RuntimeCapabilityRecord(
        backend=ExecutionBackend.WEBGPU,
        requested_provider="webgpu",
        actual_provider="webgpu",
        outcome=CapabilityOutcome.SUPPORTED,
        hardware_accelerated_verified=True,
    )
    with pytest.raises(ValueError, match="without successful execution"):
        avail_only.validate()

    # CPU cannot claim GPU acceleration
    bad_cpu = RuntimeCapabilityRecord(
        backend=ExecutionBackend.NATIVE_CPU,
        requested_provider="CPUExecutionProvider",
        actual_provider="CPUExecutionProvider",
        outcome=CapabilityOutcome.SUCCESSFUL_EXECUTION,
        hardware_accelerated_verified=True,
    )
    with pytest.raises(ValueError, match="CPU/WASM backend"):
        bad_cpu.validate()


def test_scheduler_profiles_limits_and_non_authenticity_guarantees() -> None:
    plan_schema = json.loads((ROOT / "schemas" / "execution-plan.v1.schema.json").read_text(encoding="utf-8"))
    caps = [RuntimeCapabilityRecord.native_cpu_default()]
    inp = SchedulerInputDescriptor(file_bytes=200_000, width_px=512, height_px=512)

    fast_plan = schedule_execution(ExecutionProfile.FAST, RuntimeResourceLimits.for_profile(ExecutionProfile.FAST), inp, caps)
    jsonschema.validate(fast_plan.to_dict(), plan_schema)
    assert fast_plan.absence_of_evidence_is_not_authenticity is True
    assert all(s.implies_authenticity is False for s in fast_plan.stages)
    by_stage = {s.stage: s for s in fast_plan.stages}
    assert by_stage[PipelineStage.WATERMARK_RECOVERY].status == StageScheduleStatus.SKIPPED_BY_PROFILE
    assert by_stage[PipelineStage.NEURAL_LOCALIZATION].status == StageScheduleStatus.SKIPPED_BY_PROFILE

    # Deep research skips neural localization when allow_research_models=False
    deep_no_research = schedule_execution(
        ExecutionProfile.DEEP_RESEARCH,
        RuntimeResourceLimits.for_profile(ExecutionProfile.DEEP_RESEARCH),
        inp,
        caps,
    )
    jsonschema.validate(deep_no_research.to_dict(), plan_schema)
    assert {s.stage: s for s in deep_no_research.stages}[PipelineStage.NEURAL_LOCALIZATION].status == StageScheduleStatus.SKIPPED_DISABLED_RESEARCH

    # Cancellation records explicit reason and admits=False
    cancel_plan = schedule_execution(
        ExecutionProfile.BALANCED,
        RuntimeResourceLimits.for_profile(ExecutionProfile.BALANCED),
        SchedulerInputDescriptor(file_bytes=200_000, width_px=512, height_px=512, cancelled=True),
        caps,
    )
    jsonschema.validate(cancel_plan.to_dict(), plan_schema)
    assert cancel_plan.admitted is False
    assert cancel_plan.admission_rejection_reason == "CANCELLED"

    # Oversized pixels / queue overflow rejected deterministically
    with pytest.raises(SchedulerBoundsError, match="MEDIA_INPUT_EXCEEDS_SCHEDULER_LIMITS"):
        schedule_execution(
            ExecutionProfile.FAST,
            RuntimeResourceLimits.for_profile(ExecutionProfile.FAST),
            SchedulerInputDescriptor(file_bytes=200_000, width_px=8000, height_px=8000),
            caps,
        )
    with pytest.raises(SchedulerBoundsError, match="QUEUE_FULL"):
        schedule_execution(
            ExecutionProfile.FAST,
            RuntimeResourceLimits.for_profile(ExecutionProfile.FAST),
            SchedulerInputDescriptor(file_bytes=200_000, width_px=512, height_px=512, active_queue_depth=4),
            caps,
        )


@pytest.mark.parametrize(
    "profile,has_ref,allow_res,mem_mb",
    [
        (ExecutionProfile.FAST, False, False, 512),
        (ExecutionProfile.BALANCED, True, False, 1024),
        (ExecutionProfile.BALANCED, True, False, 256),  # Resource-limited watermark skip
        (ExecutionProfile.DEEP_RESEARCH, True, False, 3584),
        (ExecutionProfile.DEEP_RESEARCH, True, True, 3584),
        (ExecutionProfile.DEEP_RESEARCH, False, True, 700),  # Resource-limited neural skip
    ],
)
def test_rust_python_scheduler_exact_canonical_json_parity(
    tmp_path: Path,
    profile: ExecutionProfile,
    has_ref: bool,
    allow_res: bool,
    mem_mb: int,
) -> None:
    cli = _rust_cli()
    if not cli.exists():
        pytest.skip("Rust CLI binary not built")

    limits = RuntimeResourceLimits.for_profile(profile)
    limits_dict = {
        "max_file_bytes": limits.max_file_bytes,
        "max_width_px": limits.max_width_px,
        "max_height_px": limits.max_height_px,
        "max_decoded_pixels": limits.max_decoded_pixels,
        "max_model_memory_mb": mem_mb,
        "max_concurrent_jobs": limits.max_concurrent_jobs,
        "max_stage_duration_ms": limits.max_stage_duration_ms,
        "max_gpu_buffer_bytes": limits.max_gpu_buffer_bytes,
        "max_queue_size": limits.max_queue_size,
        "allow_cancellation": limits.allow_cancellation,
        "unload_models_after_stage": limits.unload_models_after_stage,
    }
    caps = [
        RuntimeCapabilityRecord(
            backend=ExecutionBackend.WEBGPU,
            requested_provider="webgpu",
            actual_provider="webgpu",
            outcome=CapabilityOutcome.UNSUPPORTED,
            is_software_renderer=False,
            failure_reason="Probe disabled in offline differential fixture",
        ),
        RuntimeCapabilityRecord.native_cpu_default(),
    ]
    inp = SchedulerInputDescriptor(
        file_bytes=4096,
        width_px=640,
        height_px=480,
        has_spatial_reference=has_ref,
        allow_research_models=allow_res,
    )
    py_limits = RuntimeResourceLimits(**limits_dict)
    py_plan = schedule_execution(profile, py_limits, inp, caps)

    req_path = tmp_path / "req.json"
    req_path.write_text(
        json.dumps(
            {
                "profile": profile.value,
                "limits": limits_dict,
                "input": {
                    "file_bytes": inp.file_bytes,
                    "width_px": inp.width_px,
                    "height_px": inp.height_px,
                    "active_queue_depth": inp.active_queue_depth,
                    "has_spatial_reference": inp.has_spatial_reference,
                    "allow_research_models": inp.allow_research_models,
                    "cancelled": inp.cancelled,
                },
                "capabilities": [c.to_dict() for c in caps],
            }
        ),
        encoding="utf-8",
    )
    res = subprocess.run(
        [str(cli), "schedule-plan", "--input", str(req_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert res.stdout.strip() == canonical_json(py_plan.to_dict())
