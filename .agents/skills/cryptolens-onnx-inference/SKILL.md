---
name: cryptolens-onnx-inference
description: Use when inspecting ONNX graphs, validating model exports, checking operator/opset compatibility, evaluating quantization, or benchmarking CPU/GPU ONNX Runtime inference in CRYPTOLENS.
license: MIT
compatibility: Local ONNX Runtime (`ort` / `onnxruntime` / `onnxruntime-web`); never loads untrusted pickle/PyTorch files in production paths.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: inference-engineering
---

# CRYPTOLENS ONNX Inference

Ensures safe, deterministic, memory-bounded ONNX model inspection, export verification, quantization analysis, and cross-provider benchmarking.

## Scope Boundaries
- **In scope**: ONNX protobuf inspection (`opset_import`, input/output tensor shapes/dtypes, external data paths), safe deserialization (no arbitrary Python pickle/custom-op execution), operator compatibility (CPU, CUDA/DirectML, WebGPU/WASM), FP32 vs FP16/INT8 accuracy parity, session memory limits, and reproducible latency/memory benchmarks.
- **Out of scope**: Training or fine-tuning models, browser Manifest V3 CSP packaging (use `cryptolens-browser-security`), and WebGPU worker lifecycle (use `cryptolens-wasm-webgpu`).

## Required Prerequisites
- Verified model artifact SHA-256 and approved license (`cryptolens-model-governance`).
- Exact ONNX opset version and target runtime versions (`onnxruntime` native vs `onnxruntime-web` / `ort` Rust crate).

## Step-by-Step Workflow
1. **Verify hash & inspect protobuf safely**: Check SHA-256 before opening; parse ONNX graph metadata (`ir_version`, `opset_import`, inputs, outputs, initializers) without enabling arbitrary custom-op shared libraries.
2. **Validate operator & dynamic-shape support**: Check every graph op against target execution providers (CPU, WebGPU EP, WASM SIMD); beware dynamic axes or unsupported ops (e.g., complex FFT/custom grid_sample variants in WebGPU).
3. **Verify export & preprocessing parity**: Compare ONNX output tensors against reference implementation across deterministic inputs, checking max/mean absolute error (MAE) and localization mask IoU agreement.
4. **Evaluate quantization trade-offs**: Benchmark FP32 vs FP16 vs INT8 calibration specifically for forensic sensitivity — high-frequency noise residuals (e.g., Noiseprint++) can degrade severely under naive INT8 quantization.
5. **Enforce memory & execution bounds**: Configure intra/inter-op thread caps, memory arena limits, and maximum input image dimensions (`max_pixels`) to prevent OOM DoS on large images.
6. **Benchmark reproducibly**: Warm up sessions, record `p50`/`p95` latency and peak RSS/VRAM across fixed input resolutions, and report exact provider fallback behavior.

## Security Considerations
- **Unsafe external data paths**: An ONNX model referencing `external_data` with `../` path traversal can read arbitrary local files; reject external-data locations outside the verified model directory.
- **Custom operator DLLs**: Never load unreviewed custom-op libraries alongside untrusted `.onnx` models.
- **Pickle avoidance**: Prefer `.onnx` + `.safetensors` over `.pt`/`.pth` pickle checkpoints in all inference pipelines.

## Common Failure Cases
- **Silent EP fallback**: Believing WebGPU/CUDA ran when ONNX Runtime silently fell back to CPU for unsupported nodes, skewing latency measurements.
- **Quantization destroying forensic residuals**: INT8 quantization clipping sub-pixel camera noise or watermark perturbations.
- **Preprocessing mismatch**: RGB vs BGR channel order, `[0, 255]` vs `[0, 1]` normalization, or bilinear vs bicubic resize discrepancies between Python reference and Rust/WASM inference.

## Expected Output Format
- **ONNX Inspection & Parity Report**: `model_id | sha256 | opset | inputs_outputs | unsupported_ops_by_ep | fp32_vs_quant_delta | p50_ms | p95_ms | peak_mem_mb | ep_verified`

## Validation Requirements
- Numerical parity test (`max_abs_diff`, mask IoU >= 0.99 for FP32 export) on deterministic fixture tensors.
- Explicit check confirming zero `..` path traversal in any ONNX external-data tensor descriptors.

## Authoritative Reference Index
- Microsoft ONNX Runtime: https://github.com/microsoft/onnxruntime
- ONNX Runtime Web Docs: https://onnxruntime.ai/docs/tutorials/web/
- `pykeio/ort` (Rust ONNX Runtime bindings) / `tract` (pure-Rust ONNX evaluation).

## Positive Activation Examples
- "Inspect an ONNX forensic model's opset and check whether all operators are supported by WebGPU EP."
- "Measure whether FP16 quantization degrades watermark BER or localization mask F1."

## Negative Activation Examples
- "Audit Chrome MV3 extension permissions." -> Use `cryptolens-browser-security`.
- "Check whether a model checkpoint uses CC-BY-NC-4.0." -> Use `cryptolens-model-governance`.

## Cross-Skill Dependencies
- Requires: `cryptolens-model-governance`, `cryptolens-reproducibility`.
- Pairs with: `cryptolens-wasm-webgpu`, `cryptolens-tamper-localization`, `cryptolens-watermarking`.
