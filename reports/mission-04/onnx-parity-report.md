# CRYPTOLENS Mission 04 — ONNX Parity & Operator Inspection Report (`M04-T13`)

**Primary Skills:** `cryptolens-onnx-inference`, `cryptolens-model-governance`, `differential-review`

## 1. Graph & Operator Verification ([onnx_and_browser_probe.json](../../experiments/onnx-watermark-parity/onnx_and_browser_probe.json))

| Model Artifact | IR / Opset | Total Nodes | Unique Operators | External Data | SHA-256 Lock Match |
|---|---|---|---|---|---|
| **`encoder_Q.onnx`** | IR `8` / `ai.onnx:17` | `172` | `Add, Cast, Concat, Constant, ConstantOfShape, Conv, Gemm, Mul, Pad, Relu, Reshape, Resize, Sigmoid, Slice, Tanh, Transpose` (`16` ops) | `false` (self-contained) | `sha256:19b3d1b2...` (**PASS**) |
| **`decoder_Q.onnx`** | IR `8` / `ai.onnx:17` | `132` | `Add, Cast, Concat, Constant, Conv, Flatten, Gemm, GlobalAveragePool, MaxPool, Relu, Resize, Shape, Slice` (`13` ops) | `false` (self-contained) | `sha256:ee3268f0...` (**PASS**) |

- **Available Native Execution Providers Observed (`onnxruntime 1.32.0`):** `['AzureExecutionProvider', 'CPUExecutionProvider']` (all local executions pinned explicitly to deterministic offline `CPUExecutionProvider`).
- **Session Initialization + Real Inference Proof:** Executed genuine encode + decode tensor pipelines over random textured images rather than stopping at session load checks.

## 2. Numerical Determinism & Precision Sensitivity

- **Single-Thread vs. Multi-Thread CPU Parity (`intra_op=1` vs. `intra_op=4`):**
  - `max_abs_logit_diff_1_vs_4`: **`0.0`** (bitwise identical logits across thread counts).
  - `bit_flips_1_vs_4`: **`0`** out of `100` raw bits.
- **FP16-Cast Input Sensitivity Test:**
  - Casting normalized `[-1.0, 1.0]` `float32` tensor inputs through `float16 -> float32` prior to `decoder_Q.onnx`:
    - `fp16_input_max_abs_logit_diff`: **`0.004105`**
    - `fp16_input_bit_flips`: **`0`** out of `100` bits.
  - **Qualification:** Full FP16 weight quantization (`decoder_Q_fp16.onnx`) was not exported in Mission 04; only FP32 weights + FP16 input precision sensitivity were tested.
