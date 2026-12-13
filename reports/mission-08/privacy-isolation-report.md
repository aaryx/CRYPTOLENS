# Mission 08 Privacy Isolation & CSP Security Report (`M08-T16`, `M08-T17`)

**Date:** 2026-12-13  
**CSP Surface:** [`web/index.html`](../../web/index.html)  
**Model & Asset Distribution Boundary:** Locally vendored ES/WASM packages (`web/vendor/` staged cleanly from pinned `node_modules` `onnxruntime-web@1.31.1`), SHA-256 lock verification via WebCrypto `crypto.subtle.digest("SHA-256", ...)`.

---

## 1. Browser Content Security Policy & Same-Origin Controls

[`web/index.html`](../../web/index.html) enforces strict zero-egress CSP:

```text
default-src 'self';
script-src 'self' 'wasm-unsafe-eval';
worker-src 'self';
style-src 'self';
img-src 'self' blob: data:;
object-src 'none';
connect-src 'self';
```

- Zero CDN URLs (`cdn.jsdelivr.net`, `unpkg.com`, `cdnjs`, remote font registries) exist anywhere under `web/`.
- Local ORT runtime files (`20` files from `onnxruntime-web@1.31.1`) and Rust/WASM probe binaries (`4` files) are staged offline into `web/vendor/` (`web/scripts/prepare_assets.mjs`), never downloaded dynamically at runtime.
- `model_registry.ts` enforces strict same-origin relative path checks (no `http://` / `https://` / `//` / `..` traversal) and verifies SHA-256 digests (`models/model-lock.json`) before initializing any `InferenceSession`.

---

## 2. Live Chrome Zero-Network & Error-Isolation Measurements

Source truth: [`experiments/mission-08/results/browser_wasm_webgpu_results.json`](../../experiments/mission-08/results/browser_wasm_webgpu_results.json) (Chrome `158.0.8127.109` via Playwright request interception across three isolated server configurations):

| Chrome Profile Mode | `COOP/COEP` | External Network Requests | Console + Page Errors | Local WASM Init (ms) | Outcome |
|---|---|---:|---:|---:|---|
| `headless_single_thread_no_coop` | `false` | **`0`** | **`0`** | `47.20` | Safe single-thread fallback |
| `headless_coop_coep_isolated` | `true` | **`0`** | **`0`** | `45.59` | Threaded SIMD WASM + local `decoder_Q.onnx` ORT verified |
| `chrome_vulkan_webgpu_probe` | `true` | **`0`** | **`0`** | `54.09` | Zero egress; WebGPU returned `null`, fell back cleanly to WASM |

Every Playwright `route` / `request` check confirmed `externalRequestsCount == 0` outside the loopback localhost test server (`127.0.0.1`), including during signed C2PA parsing, malformed PNG rejection, worker cancellation, tampered ONNX hash rejection, and WebGPU fallback simulation.

---

## 3. Offline Strict Policy Guarantees (Rust & Python)

- **`crates/cryptolens-provenance/src/c2pa_adapter.rs` & `policy.py`:** `ExecutionMode::OfflineStrict` / `PolicyConfig(mode="offline_strict")` forbids remote C2PA manifest fetching and live OCSP/CRL revocation requests (validated in Rust unit tests + targeted privacy mutants `M08-MUT-13` and `M08-MUT-14`, both `KILLED`).
- **Offline Worker Verification (`web/src/worker.ts`):** Processes selected file `Uint8Array` buffers entirely inside a dedicated Web Worker (`ArrayBuffer` transferable ownership) without writing user media to `localStorage`, IndexedDB, or external origins.
- **Residual Limitations:** Native browser hardware WebGPU execution remains `[BLOCKED / NOT_VERIFIED]` on this host, so zero-egress behavior on hardware Dawn/D3D12 shader caches is untested on Chrome `158` here.
