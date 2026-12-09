# CRYPTOLENS Mission 04 — Browser ONNX/WASM & WebGPU Feasibility Report (`M04-T13`)

**Primary Skills:** `cryptolens-wasm-webgpu`, `cryptolens-onnx-inference`, `cryptolens-browser-security`

## 1. Real Chromium Browser Capability Probe ([onnx_and_browser_probe.json](../../experiments/onnx-watermark-parity/onnx_and_browser_probe.json))

| Probe Dimension | Observed Result (`chrome.exe --headless=new`) | Technical Interpretation |
|---|---|---|
| `wasm_supported` | **`true`** | Standard WebAssembly execution enabled |
| `wasm_simd_probe` | **`true`** | Validated WebAssembly 128-bit SIMD instruction (`v128`) support for client-side ONNX/WASM acceleration |
| `webgpu_api_present` | **`true`** | `navigator.gpu` API exposed |
| `adapter_acquired` | **`false`** (`adapter_info: null`, `device_created: false`) | Under sandboxed `--headless=new` default Chromium launch on this Windows host, no WebGPU hardware or software adapter initialized without explicit fallback flags |
| `chrome_exit_code` | **`0`** | Clean loopback HTML execution (`127.0.0.1`) |

## 2. Feasibility Conclusions & Honest Disclosures

1. **WebAssembly CPU Path Ready (`wasm-simd`):** `encoder_Q.onnx` (`17.31 MB`) + `decoder_Q.onnx` (`47.40 MB`) use only standard Opset 17 convolutional/resize/GEMM primitives and fit comfortably within MV3 offscreen worker memory budgets alongside the `6.27 MB` C2PA/Spatial WASM module (`M03-T14`), especially if decoding only (`47.40 MB`) inside browser verification extensions.
2. **WebGPU Hardware Acceleration NOT Claimed:** Because `navigator.gpu.requestAdapter()` returned `null` (`adapter_acquired: false`) under default Chromium headless probing, **RTX 3050 hardware WebGPU inference is NOT verified** and WASM SIMD (`CPU` worker) remains the safe deterministic default (`INV-WASM-FALLBACK`).
3. **Production Extension Scope Excluded (`Section 3`):** Packaging `onnxruntime-web` MV3 assets (`wasm-pack` + ONNX offscreen workers) belongs cleanly to Mission 05/06 rather than Mission 04.
