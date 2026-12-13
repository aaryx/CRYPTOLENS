# CRYPTOLENS — Browser Inference & GPU Fallback Execution Evidence (`M08-T11`, `M08-T12`)

**Primary Skills Applied:** `cryptolens-wasm-webgpu`, `cryptolens-onnx-inference`, `experimental-design`, `rust-best-practices`  
**Raw Artifact:** [`experiments/mission-08/results/browser_wasm_webgpu_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-08/results/browser_wasm_webgpu_results.json)  
**Hardware WebGPU Gate Status:** **`BLOCKED / NOT_VERIFIED`** *(Automated Chrome 158 exposed `null` or `microsoft/warp` CPU software rasterizer; zero RTX 3050 hardware WebGPU timings claimed.)*  
**Browser `onnxruntime-web` WASM SIMD Inference (`TrustMark Q decoder_Q.onnx`):** **`PASS [VERIFIED]`**

---

## 1. Verified Browser Execution Metrics (`TrustMark Q` `decoder_Q.onnx`, `47.4 MB`)

Executed locally inside Google Chrome `158.0.8127.109` Web Worker (`crossOriginIsolated = true`, multi-threaded WASM SIMD, zero external network requests):

| Configuration / Optimization Check (`M08-T12`) | Model Load (`ms`) | Cold Run (`ms`) | Warm Median (`ms`, `n=5`) | Output Preview Match vs Reference | Outcome |
|---|---:|---:|---:|---|---|
| **Headed/Isolated WASM (`tensorReuse = false`)** | `229.1 – 295.3` *(warm worker)* | `134.3` | `123.5 – 133.6` | Exact float32 vector match (`-0.334627, -0.209552, ...`) | **PASS** |
| **Headed/Isolated WASM (`tensorReuse = true`)** | `121.8 – 184.5` | `96.2` | **`99.8 – 101.3`** (`-18% to -25%`) | Exact float32 match | **PASS** |
| **Simulated `GPUDevice.lost` Fallback Check** | `1,186.7` | `284.9` | — | `watermarkResult.actual_ep = "wasm"`, `fallback_from = "webgpu"`, `outcome = "runtime_failure"` | **PASS** |
| **GPU-resident tensors / WebGPU Graph Capture (`M08-T12`)** | — | — | — | Hardware RTX 3050 WebGPU adapter blocked in headless/Playwright Chrome (`microsoft/warp` only) | **BLOCKED (Not Falsified)** |

---

## 2. Telemetry Honesty Note

Standard browser WebGPU and Worker APIs in Chromium do **not** expose physical GPU VRAM usage; every `WorkerVerifyResultEvent` explicitly emits `telemetry.gpuMemoryMeasured = false` alongside a structured limitation notice rather than estimating VRAM figures.
