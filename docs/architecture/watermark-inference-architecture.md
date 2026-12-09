# CRYPTOLENS Watermark On-Device & Browser Inference Architecture (`M04-T13`)

**Primary Skills:** `cryptolens-onnx-inference`, `cryptolens-wasm-webgpu`, `cryptolens-model-governance`

## 1. Local Offline Execution Architecture
- **Selected Inference Format:** Static-graph **ONNX IR v8 (`ai.onnx` Opset 17)** verified with `external_data_used: false` (`encoder_Q.onnx` `17.31 MB`, `decoder_Q.onnx` `47.40 MB`, `MIT License`).
- **Pre-Session Integrity Gate:** `OfflineTrustMarkOnnxBackend.from_lockfile()` computes full SHA-256 digests of both ONNX artifacts against `models/model-lock.json` and rejects directory escapes (`..`) prior to initializing `ort.InferenceSession(..., providers=["CPUExecutionProvider"])`.
- **No Unbounded Downloads or Pickle (`CWE-502`):** Runtime inference loads solely from verified local paths; PyTorch `.ckpt`/`.pth` loading is banned from inference paths.

## 2. Tensor Contracts & Preprocessing Parity Rules
- **Encoder Inputs:** `onnx::Concat_0` `[1, 3, 256, 256]` (`float32` normalized to `[-1.0, 1.0]` RGB bilinear-resized from center region/full image respecting `aspect_ratio_lim = 2.0`), `onnx::Gemm_1` `[1, 100]` (`float32` `{0.0, 1.0}` BCH packet) -> Output `image` `[1, 3, 256, 256]`.
- **Residual Removal & Scaling:** Subtract per-channel spatial mean of `(stego - cover)` before bilinear upscaling to target dimensions, blend with configurable `strength`, apply 1% boundary feathering (`feather_paste`).
- **Decoder Input:** `image` `[1, 3, 256, 256]` (`float32` `[-1.0, 1.0]`) -> `output` `[1, 100]` logits -> non-finite check (`np.isfinite`) -> threshold/margin + BCH ECC decode.

## 3. Native & Browser Compatibility Boundaries
- Standard Opset 17 operators (`Conv` 53, `Relu` 49, `Add` 16, `Cast` 2, `Resize` 1, `Gemm` 1, `GlobalAveragePool` 1, `MaxPool` 1, `Shape`/`Slice`/`Concat`) execute natively under ONNX Runtime `CPUExecutionProvider` and map directly to ONNX Runtime Web WASM (`onnxruntime-web`) or WebGPU EPs where real GPU adapters initialize cleanly (`device.lost` watchdog required).
