---
name: cryptolens-wasm-webgpu
description: Use when designing, porting, or benchmarking WebAssembly and WebGPU execution paths, browser worker isolation, CPU fallbacks, or native/browser numerical parity in CRYPTOLENS.
license: MIT
compatibility: Browser runtime (Chrome/Chromium/Web Workers); requires explicit hardware/API detection, never assumes GPU implies WebGPU.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: browser-compute
---

# CRYPTOLENS WASM and WebGPU

Governs portable WebAssembly compilation, WebGPU feature probing, worker isolation, graceful CPU fallback, and native-vs-browser numerical parity.

## Scope Boundaries
- **In scope**: `wasm32-unknown-unknown` / `wasm-bindgen` / `wasm-pack` architecture, WebGPU adapter/device probing (`navigator.gpu`), GPU buffer & memory management, `device.lost` recovery, Web Worker offloading, cancellation via `AbortController`/worker termination, WASM SIMD/threads vs single-threaded CPU fallback, and native/browser parity checks.
- **Out of scope**: Chrome Manifest V3 CSP & messaging security (use `cryptolens-browser-security`), ONNX operator graph inspection (use `cryptolens-onnx-inference`), and C2PA spec semantics (use `cryptolens-c2pa-provenance`).

## Required Prerequisites
- Clear separation of **crypto/parsing WASM** (deterministic, integer/byte exact) from **neural inference WebGPU/WASM** (floating-point, memory-intensive).
- Never assume an installed discrete GPU means headless or extension WebGPU is enabled or functional.

## Step-by-Step Workflow
1. **Probe capabilities explicitly**: Check `WebAssembly`, WASM SIMD (`wasm-feature-detect`), `crossOriginIsolated` (for `SharedArrayBuffer` threads), `navigator.gpu`, `requestAdapter()`, and `adapter.features` / `limits` (max buffer size, `shader-f16`).
2. **Isolate compute in Web Workers**: Run media parsing, cryptographic hashing, and neural inference off the UI/popup thread inside dedicated Workers (or MV3 offscreen/worker contexts).
3. **Design deterministic CPU fallback**: Fall back cleanly from `webgpu` -> `wasm` (SIMD/threads) -> single-threaded `wasm` while logging the exact active execution provider in the evidence report.
4. **Bound memory & handle GPU device loss**: Enforce `maxBufferSize` and tile large images; explicitly release `ort.Tensor` / GPU buffers (`dispose()`) and wire `device.lost` handlers to clean up and fall back to WASM CPU rather than hanging.
5. **Support cancellation**: Allow user-initiated abort or timeout cancellation cleanly between tiles/stages.
6. **Verify native/browser parity**: Compare native Rust/Python outputs against browser WASM/WebGPU outputs on identical test inputs (exact byte match for crypto/Merkle/C2PA; bounded floating-point tolerance for neural models).

## Security Considerations
- Extension/worker WASM must be packaged locally and compiled without `unsafe-eval` where possible (`wasm-unsafe-eval` only if strictly required by MV3 CSP; verify Chrome MV3 policies in `cryptolens-browser-security`).
- Bound image decoding dimensions before allocating `ImageData` or WASM linear memory (4GB WASM32 ceiling!).

## Common Failure Cases
- **4GB WASM32 OOM**: Decoding a 100MP image or loading multiple large FP32 ONNX models simultaneously in 32-bit WASM linear memory.
- **Headless/sandbox WebGPU failure**: Tests assuming `navigator.gpu` succeeds in CI or restricted browser sandboxes without fallback.
- **FP16 WebGPU overflow**: `shader-f16` producing `NaN`/inf in high-magnitude intermediate layers compared to native FP32.

## Expected Output Format
- **Browser Runtime Capability & Parity Report**: `browser_version | wasm_simd | cross_origin_isolated | webgpu_adapter | active_ep | max_buffer_bytes | native_browser_delta | fallback_verified`

## Validation Requirements
- Automated browser check recording real adapter info, fallback trigger test (forced WebGPU unavailability -> WASM CPU), and numerical agreement against native fixtures.

## Authoritative Reference Index
- `wasm-bindgen`: https://github.com/wasm-bindgen/wasm-bindgen
- `gfx-rs/wgpu`: https://github.com/gfx-rs/wgpu
- ONNX Runtime Web: https://onnxruntime.ai/docs/tutorials/web/
- W3C WebGPU Specification.

## Positive Activation Examples
- "Design a Web Worker pipeline with WebGPU probing and WASM SIMD fallback for tile verification."
- "Compare native Rust SHA-256 Merkle verification against wasm-bindgen browser output."

## Negative Activation Examples
- "Draft Chrome extension host_permissions and CSP." -> Use `cryptolens-browser-security`.
- "Audit Rust unsafe FFI bindings." -> Use `cryptolens-media-parser-security`.

## Cross-Skill Dependencies
- Pairs with: `cryptolens-onnx-inference`, `cryptolens-browser-security`, `cryptolens-reproducibility`, `rust-best-practices`.
