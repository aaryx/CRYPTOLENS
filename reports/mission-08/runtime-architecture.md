# CRYPTOLENS — Hardware-Aware Capability & Scheduler Runtime Architecture (`M08-T05`, `M08-T06`)

**Primary Skills Applied:** `cryptolens-wasm-webgpu`, `cryptolens-onnx-inference`, `cryptolens-evidence-fusion`, `rust-best-practices`, `sharp-edges`  
**Task Status:** **`PASS [VERIFIED]`**

---

## 1. Typed Runtime Capability System (`M08-T05`)

Defined identically across [`crates/cryptolens-types/src/runtime.rs`](file:///d:/Project/CRYPTOLENS/crates/cryptolens-types/src/runtime.rs), [`src/cryptolens_ref/runtime/capabilities.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/runtime/capabilities.py), and [`schemas/runtime-capability.v1.schema.json`](file:///d:/Project/CRYPTOLENS/schemas/runtime-capability.v1.schema.json):

- **Execution Backends:** `native_cpu`, `wasm_cpu`, `wasm_simd`, `webgpu`, `native_gpu_directml`, `native_gpu_cuda`.
- **Outcome Taxonomy:** `supported`, `unsupported`, `explicitly_disabled`, `initialization_failure`, `runtime_failure`, `successful_execution`.
- **Anti-Spoofing Invariants Enforced by `validate()`:**
  1. Software renderers (`is_software_renderer = true`, or adapter strings containing `"swiftshader"` / `"microsoft basic render"`) **cannot** set `hardware_accelerated_verified = true`.
  2. Merely detecting `navigator.gpu` / `supported` **cannot** set `hardware_accelerated_verified = true`; actual inference completion (`successful_execution`) is required.
  3. CPU/WASM backends cannot set `hardware_accelerated_verified = true`.
  4. Any fallback where `actual_provider != "webgpu"` on a `webgpu` request must record `fallback_from`.

---

## 2. Bounded Multi-Profile Scheduler (`M08-T06`)

Implemented in [`crates/cryptolens-policy/src/scheduler.rs`](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/scheduler.rs) and [`src/cryptolens_ref/runtime/scheduler.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/runtime/scheduler.py) against [`schemas/execution-plan.v1.schema.json`](file:///d:/Project/CRYPTOLENS/schemas/execution-plan.v1.schema.json):

| Profile | Max File | Max Pixels | Model RAM Cap | Queue Cap | Default Stage Policy |
|---|---:|---:|---:|---:|---|
| **`fast`** | `32 MiB` | `24,000,000` | `512 MB` | `4` | `c2pa_provenance` + `spatial_merkle` (if ref) + `classical_forensics`; skips `watermark_recovery` & `neural_localization` (`SKIPPED_BY_PROFILE`) |
| **`balanced`** | `64 MiB` | `24,000,000` | `1024 MB` | `4` | Adds `watermark_recovery` (`TrustMark Q`) when ML backend + RAM budget permit |
| **`deep_research`** | `64 MiB` | `24,000,000` | `3584 MB` | `2` | Opts into sequential unloaded `neural_localization` only when `allow_research_models = true` |

**Security & Epistemic Invariants:**
- Oversized pixels/files reject cleanly with typed `BoundsViolation("MEDIA_INPUT_EXCEEDS_SCHEDULER_LIMITS")`.
- Saturated worker queues reject cleanly with typed `BoundsViolation("QUEUE_FULL")`.
- Caller cancellation emits `admitted = false`, `admission_rejection_reason = "CANCELLED"`, all stages marked `cancelled`.
- Software renderers (`SwiftShader`) are deprioritized behind `NativeCpu` / `WasmSimd`.
- Every `ExecutionPlan` enforces `absence_of_evidence_is_not_authenticity = true` and `implies_authenticity = false` across all stage entries; skipped detectors populate `incomplete_evidence_reasons` explicitly.

**Verification Evidence:** `cargo test -p cryptolens-types -p cryptolens-policy` (`100%` pass) and `pytest tests/test_m08_runtime_and_scheduler.py` (`8 passed`, including `6` parameterized Rust-vs-Python exact canonical JSON differential checks).
