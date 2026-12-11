# CRYPTOLENS Mission 05: Browser WASM & WebGPU Inference Feasibility Report (`M05-T13`)

**Probe Artifact:** [onnx_browser_probe.json](file:///d:/Project/CRYPTOLENS/experiments/onnx-forensics-probe/onnx_browser_probe.json)  
**Skill Applied:** `cryptolens-wasm-webgpu`

---

## 1. Empirical Chromium Capability Probe Output

Executed [run_forensic_onnx_and_browser_probe.py](file:///d:/Project/CRYPTOLENS/experiments/onnx-forensics-probe/run_forensic_onnx_and_browser_probe.py) against local installed **`chrome.exe`** (`HeadlessChrome/158.0.0.0`, Windows 11 x64):

| Probe Property | Observed Value | Interpretation |
|---|---|---|
| `wasmSupported` / `wasmExecOk` | `true` / `true` | Browser WebAssembly execution works cleanly (verified via standalone WASM instantiate + invoke). |
| `crossOriginIsolated` | `false` | Without COOP/COEP headers in standalone/MV3 sandboxed context, `SharedArrayBuffer` multi-threaded WASM SIMD is unavailable; execution defaults to single-thread WASM. |
| `deviceMemoryGb` / `hardwareConcurrency` | `8` / `12` | Host browser reports 8 GB memory cap (critical for `wasm32` 4 GB ceiling!). |
| `webgpuSupportedApi` | `true` | `navigator.gpu` API surface is exposed by Chrome 158. |
| **`adapterAcquired`** | **`false`** | **Honest Hardware Result:** `navigator.gpu.requestAdapter()` returned `null` in headless Chromium; no hardware WebGPU GPU adapter (`RTX 3050`) was acquired (`hardwareGpuWebGpuVerified = false`, `softwareRendererDetected = false`). |
| `fallbackTriggeredToWasmCpu` | `true` | Verification/inference pipeline cleanly falls back to CPU/WASM rather than crashing or hanging on `adapter == null`. |

---

## 2. Browser Feasibility Assessment for M05 Forensic Models

1. **Classical Baselines (`ELA`, `NoiseResidual`, `JpegBlock`, `LocalFrequency`, `CopyMoveORB`)**: Pure-pixel bounded convolutions/statistics — **feasible in browser WASM / Worker** with low RAM (`< 100 MB`).
2. **SAFIRE ViT-B-Adaptor (`safire_encoder_v1.onnx`, `372 MB` + `safire_decoder_v1.onnx`, `16.5 MB`)**: **UNSUITABLE for unquantized in-browser WASM CPU** on 8 GB hosts (took `36.96s` cold / `73.95s` warm in native CPU C++ ORT; WASM32 single-threaded linear memory would risk OOM/tab termination without quantized/WebGPU hardware offload).
3. **TruFor (`trufor_research_v1.onnx`, `275.7 MB`)**: **Borderline in browser CPU WASM (`~5.8s` native warm CPU at `384x512`)** and **LEGALLY EXCLUDED from commercial/public browser extension bundles** due to `GRIP-UNINA Informational/Nonprofit Only` weights license (`M05-T03`).
4. **Architectural Conclusion for Mission 06**: Mission 06 browser extension must prioritize fast, permissively licensed cryptographic verification (`C2PA` + `Spatial Merkle` WASM) + lightweight classical/compact ONNX checks, relegating `TruFor`/`SAFIRE` unquantized execution to native local desktop CLI/sidecar unless hardware WebGPU + quantized permissive weights are validated interactively.
