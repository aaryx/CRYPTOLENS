# ADR-004: FORGEMESH Capability-Aware Runtime, WebAssembly Core, and Bounded Inference Architecture

- **Status:** Accepted (with WebGPU hardware execution `[BLOCKED / NOT_VERIFIED]` on host GPU adapter)
- **Date:** 2026-12-13
- **Mission:** Mission 08 (`FORGEMESH`)
- **Deciders:** CRYPTOLENS Engineering & Research Architecture

## Context

Prior to Mission 08 (`Veritas`), CRYPTOLENS combined a modular Rust workspace (`cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, `cryptolens-spatial`, `cryptolens-fixtures`) with a Python reference orchestrator (`src/cryptolens_ref/`) and a minimal experimental `wasm-c2pa-probe`. Three structural issues blocked portable browser deployment and consumer-hardware viability (`Ryzen 5 5600H` + `8 GB RAM`):

1. **No runtime capability schema or fallback state machine:** Clients lacked typed distinction between `supported`, `unsupported`, `explicitly_disabled`, `initialization_failure`, `runtime_failure`, and `successful_execution`, or protections against software GPU adapters (`Microsoft WARP`, `SwiftShader`) claiming hardware acceleration.
2. **Unbounded ORT C++ Arena Allocations:** ONNX Runtime's default CPU memory arena + speculative memory pattern consumed `958 MB–5,510 MB` native OS Commit (`3.89 GB` Working Set on SAFIRE) on variable-resolution images while `tracemalloc` under-reported only Python objects (`16.7–220.5 MB`).
3. **Resizing vs. Tiled Passive Inspection:** Center-cropping / downscaling `2048x1536` assets missed peripheral splices (`0.030–0.039` TruFor score).

## Decision

1. **Typed Capability & Scheduler Layer (`cryptolens-types`, `cryptolens-policy`, `src/cryptolens_ref/runtime/`):**
   - Enforce `cryptolens.runtime_capability.v1` and `cryptolens.execution_plan.v1` schemas deterministically across Rust CLI, Python, TypeScript, and `reconcile_v2`.
   - Enforce three explicit profiles (`FAST`, `BALANCED`, `DEEP_RESEARCH`) with capped dimensions, decoded pixel limits, concurrency limits, bounded queue depth, cooperative cancellation, and `implies_authenticity = false` on every skipped or unavailable stage.
   - Explicitly flag any `swiftshader`, `llvmpipe`, `lavapipe`, `software`, or `Microsoft WARP` (`arch == "warp"` or D3D12 generic empty description) adapter with `is_software_renderer = true` and force `hardware_accelerated_verified = false`.
2. **Eight-Endpoint Zero-Egress Rust-to-WASM Core (`experiments/wasm-c2pa-probe/`):**
   - Expose bounded ingestion, native C2PA verification, spatial Merkle commitment/verification, `reconcile_v2`, and `schedule_plan` via `wasm-bindgen` (`-Oz` optimization: `-26.86%` raw `.wasm`, `-9.43%` gzip).
   - Isolate browser execution inside a dedicated ES Module Web Worker (`web/src/worker.ts`) under strict same-origin CSP (`default-src 'self'`, zero CDN URLs) and WebCrypto SHA-256 verification before loading local ONNX files (`onnxruntime-web@1.31.1`).
3. **Arena-Free Session Tuning & Overlapping Tiling (`src/cryptolens_ref/forensics/backend.py`):**
   - Disable `enable_cpu_mem_arena` & `enable_mem_pattern`, pin `intra_op_threads = 4`, enable `unload_session` / `unload_all` sequential teardown, and provide stride-`384` `512x512` overlapping `run_trufor_tiled` for high-resolution inputs.

## Consequences & Trade-Offs

- **Positive:** Exact Rust/Python/Browser-WASM cryptographic & spatial parity; `-50.36%` private bytes on TruFor (`-86.87%` steady WS / `-78.05%` private bytes + `6.11x` speedup on SAFIRE); `14/14` security mutants killed; peripheral `2048px` splices recovered cleanly (`0.9395–0.9992` score vs `0.030–0.039` crop).
- **Negative / Preserved Constraints:** Browser hardware WebGPU execution remains `[BLOCKED / NOT_VERIFIED]` on Windows Chrome `158` (`requestAdapter()` returned `null` or `Microsoft WARP`); `TrustMark Q` dynamic INT8 quantization failed ORT graph type checks (`tensor(float16)` input); `SAFIRE` still exhibits a transient `3.70 GB` peak working set requiring `DEEP_RESEARCH` gating.
