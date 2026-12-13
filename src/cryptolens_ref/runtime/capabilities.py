"""M08-T05: Typed hardware/software runtime capability layer."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

RUNTIME_CAPABILITY_SCHEMA_VERSION = "cryptolens.runtime_capability.v1"


class ExecutionBackend(StrEnum):
    NATIVE_CPU = "native_cpu"
    WASM_CPU = "wasm_cpu"
    WASM_SIMD = "wasm_simd"
    WEBGPU = "webgpu"
    NATIVE_GPU_DIRECTML = "native_gpu_directml"
    NATIVE_GPU_CUDA = "native_gpu_cuda"

    @property
    def is_gpu_backend(self) -> bool:
        return self in (
            ExecutionBackend.WEBGPU,
            ExecutionBackend.NATIVE_GPU_DIRECTML,
            ExecutionBackend.NATIVE_GPU_CUDA,
        )


class CapabilityOutcome(StrEnum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    EXPLICITLY_DISABLED = "explicitly_disabled"
    INITIALIZATION_FAILURE = "initialization_failure"
    RUNTIME_FAILURE = "runtime_failure"
    SUCCESSFUL_EXECUTION = "successful_execution"


@dataclass(frozen=True)
class RuntimeCapabilityRecord:
    backend: ExecutionBackend
    requested_provider: str
    actual_provider: str
    outcome: CapabilityOutcome
    is_software_renderer: bool = False
    hardware_accelerated_verified: bool = False
    wasm_simd_supported: bool = False
    cross_origin_isolated: bool = False
    threading_supported: bool = True
    browser_user_agent: str | None = None
    adapter_vendor: str | None = None
    adapter_architecture: str | None = None
    adapter_description: str | None = None
    max_buffer_size_bytes: int | None = None
    max_storage_buffer_binding_size_bytes: int | None = None
    failure_reason: str | None = None
    fallback_from: ExecutionBackend | None = None
    schema_version: str = RUNTIME_CAPABILITY_SCHEMA_VERSION

    def validate(self) -> None:
        if self.schema_version != RUNTIME_CAPABILITY_SCHEMA_VERSION:
            raise ValueError("invalid runtime capability schema_version")
        if not self.requested_provider.strip() or not self.actual_provider.strip():
            raise ValueError("requested_provider and actual_provider must be non-empty")
        if self.is_software_renderer and self.hardware_accelerated_verified:
            raise ValueError(
                "software renderer (e.g. SwiftShader) cannot claim hardware_accelerated_verified"
            )
        if self.hardware_accelerated_verified and not self.backend.is_gpu_backend:
            raise ValueError("CPU/WASM backend cannot claim hardware_accelerated_verified")
        if self.hardware_accelerated_verified and self.outcome != CapabilityOutcome.SUCCESSFUL_EXECUTION:
            raise ValueError(
                "GPU availability alone cannot claim hardware_accelerated_verified without successful execution"
            )
        if (
            self.backend == ExecutionBackend.WEBGPU
            and self.outcome == CapabilityOutcome.SUCCESSFUL_EXECUTION
            and "webgpu" not in self.actual_provider.lower()
            and self.fallback_from is None
        ):
            raise ValueError(
                "webgpu capability reporting non-webgpu actual_provider must declare fallback_from"
            )
        low_v = (self.adapter_vendor or "").lower()
        low_a = (self.adapter_architecture or "").lower()
        low_d = (self.adapter_description or "").lower()
        combined = f"{low_v} {low_a} {low_d}"
        if (
            any(m in combined for m in ("swiftshader", "microsoft basic render", "llvmpipe"))
            or low_a == "warp"
            or (low_v == "microsoft" and (low_d == "" or "warp" in low_d))
        ) and not self.is_software_renderer:
            raise ValueError("Software/WARP/SwiftShader adapter must set is_software_renderer=True")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        d = asdict(self)
        d["backend"] = str(self.backend.value)
        d["outcome"] = str(self.outcome.value)
        d["fallback_from"] = str(self.fallback_from.value) if self.fallback_from is not None else None
        return d

    @classmethod
    def native_cpu_default(cls) -> "RuntimeCapabilityRecord":
        return cls(
            backend=ExecutionBackend.NATIVE_CPU,
            requested_provider="CPUExecutionProvider",
            actual_provider="CPUExecutionProvider",
            outcome=CapabilityOutcome.SUPPORTED,
            threading_supported=True,
        )


def probe_local_python_capabilities() -> list[RuntimeCapabilityRecord]:
    """Inspect actually available local Python ONNX Runtime execution providers cleanly."""
    caps = [RuntimeCapabilityRecord.native_cpu_default()]
    try:
        import onnxruntime as ort  # noqa: PLC0415

        providers = set(ort.get_available_providers())
    except Exception as exc:  # noqa: BLE001
        caps.append(
            RuntimeCapabilityRecord(
                backend=ExecutionBackend.NATIVE_GPU_CUDA,
                requested_provider="CUDAExecutionProvider",
                actual_provider="CPUExecutionProvider",
                outcome=CapabilityOutcome.INITIALIZATION_FAILURE,
                failure_reason=f"onnxruntime import probe error: {exc}",
                fallback_from=ExecutionBackend.NATIVE_GPU_CUDA,
            )
        )
        return caps

    if "CUDAExecutionProvider" in providers:
        caps.append(
            RuntimeCapabilityRecord(
                backend=ExecutionBackend.NATIVE_GPU_CUDA,
                requested_provider="CUDAExecutionProvider",
                actual_provider="CUDAExecutionProvider",
                outcome=CapabilityOutcome.SUPPORTED,
                hardware_accelerated_verified=False,
                threading_supported=True,
            )
        )
    else:
        caps.append(
            RuntimeCapabilityRecord(
                backend=ExecutionBackend.NATIVE_GPU_CUDA,
                requested_provider="CUDAExecutionProvider",
                actual_provider="none",
                outcome=CapabilityOutcome.UNSUPPORTED,
                failure_reason="CUDAExecutionProvider absent in local onnxruntime package",
                threading_supported=True,
            )
        )

    if "DmlExecutionProvider" in providers:
        caps.append(
            RuntimeCapabilityRecord(
                backend=ExecutionBackend.NATIVE_GPU_DIRECTML,
                requested_provider="DmlExecutionProvider",
                actual_provider="DmlExecutionProvider",
                outcome=CapabilityOutcome.SUPPORTED,
                hardware_accelerated_verified=False,
                threading_supported=True,
            )
        )
    else:
        caps.append(
            RuntimeCapabilityRecord(
                backend=ExecutionBackend.NATIVE_GPU_DIRECTML,
                requested_provider="DmlExecutionProvider",
                actual_provider="none",
                outcome=CapabilityOutcome.UNSUPPORTED,
                failure_reason="DmlExecutionProvider absent in local onnxruntime package",
                threading_supported=True,
            )
        )
    return caps
