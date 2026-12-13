# CRYPTOLENS — Browser WebGPU Compatibility & Fallback Report (`M08-T10`, `M08-T11`)

**Primary Skills Applied:** `cryptolens-onnx-inference`, `cryptolens-wasm-webgpu`, `cryptolens-model-governance`  
**Honest Gate Status:**
- **`M08-T10` (Pinned Local `onnxruntime-web` Integration):** **`PASS [VERIFIED]`**
- **`M08-T11` (Hardware RTX 3050 WebGPU Execution):** **`BLOCKED / NOT_VERIFIED [EMPIRICALLY SOFTWARE-FALLBACK ONLY]`**

---

## 1. Local `onnxruntime-web` Provisioning (`web/`, Zero CDN)

- **Pinned Package:** `onnxruntime-web@1.31.1` installed strictly locally (`web/package.json`), staged into gitignored `web/vendor/ort/` (`20` `.wasm` / `.mjs` runtime files including `ort-wasm-simd-threaded.wasm` (`14.85 MB`) and `ort-wasm-simd-threaded.jsep.wasm` (`29.52 MB`)).
- **Zero CDN & Hash Lock Enforcement:** Web Worker (`web/src/worker.ts`) configures `ort.env.wasm.wasmPaths` strictly relative to `import.meta.url` (`../vendor/ort/`). Model weights are verified against pinned SHA-256 (`crypto.subtle.digest('SHA-256', ...)`) before `InferenceSession.create`; tampering `1` byte in `decoder_Q.onnx` rejected cleanly with `MODEL_HASH_MISMATCH`.

---

## 2. Exhaustive Chrome `158` Adapter & Software-Renderer Audit

Host hardware possesses an **NVIDIA GeForce RTX 3050 Laptop GPU** (`4096 MiB` VRAM, driver `32.0.16.1091`) plus **AMD Radeon(TM) Graphics** (`512 MiB`). Across six controlled Chrome `158.0.8127.109` launch configurations (`http://127.0.0.1` secure context):

| Launch Configuration | `navigator.gpu` | `requestAdapter()` Result | `isFallbackAdapter` | Cryptolens Classification |
|---|---|---|---|---|
| Headless default (`--no-sandbox`) | Present | `null` | — | `unsupported` |
| Headless `--enable-unsafe-webgpu --use-angle=vulkan --ignore-gpu-blocklist` | Present | `null` | — | `unsupported` |
| Headless `--enable-unsafe-webgpu --enable-unsafe-swiftshader` | Present | `vendor="microsoft", arch="warp", desc=""` | `false` / depends | **Rejected as software renderer** |
| **Headed persistent Chrome** (`ignoreDefaultArgs` stripping `--disable-gpu`, `--enable-unsafe-webgpu`, `--ignore-gpu-blocklist`) | Present | **`vendor="microsoft", arch="warp", desc=""`, `maxBufferSize=268,435,456`** | **`false` (!)** | **Rejected as Microsoft WARP CPU rasterizer (`is_software_renderer = true`)** |
| **Headed persistent Chrome** `--use-angle=d3d11` (`high-performance` & `low-power`) | Present | **`vendor="microsoft", arch="warp"`** | **`false`** | **Rejected as Microsoft WARP CPU rasterizer** |
| **Headed persistent Chrome** `--use-angle=vulkan --enable-features=Vulkan` | Present | `null` | — | `unsupported` |

**Critical Anti-Spoofing Finding:** Chrome `158` on Windows 11 in Playwright-launched Chromium exposed Microsoft WARP (`vendor: "microsoft", arch: "warp"`, `isFallbackAdapter: false`, empty `description`) even with `headless: false` and `--ignore-gpu-blocklist`. Without explicit `arch == "warp"` filtering in `web/src/capabilities.ts`, `crates/cryptolens-types/src/runtime.rs`, and `src/cryptolens_ref/runtime/capabilities.py`, standard WebGPU capability checks would falsely report a software CPU rasterizer as hardware GPU acceleration.

Per Mission 08 rules (`A software renderer is not hardware acceleration. If real GPU execution is unavailable, preserve the implementation but report the hardware gate as BLOCKED or NOT VERIFIED`), hardware WebGPU inference on RTX 3050 is recorded cleanly as **`BLOCKED` / `NOT_VERIFIED`**, while full browser WASM-SIMD execution of `TrustMark Q` (`decoder_Q.onnx`) is verified end-to-end.
