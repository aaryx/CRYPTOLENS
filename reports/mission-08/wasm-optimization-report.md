# CRYPTOLENS — WebAssembly Size & Memory Optimization Report (`M08-T08`)

**Primary Skills Applied:** `cryptolens-wasm-webgpu`, `rust-best-practices`, `sharp-edges`, `experimental-design`  
**Task Status:** **`PASS [VERIFIED — EXCEEDS 15% RAW SIZE TARGET]`**

---

## 1. Compiler Flags & Optimization Pipeline

- **`[profile.release]` (`experiments/wasm-c2pa-probe/Cargo.toml`):** `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`.
- **Custom Section Handling Fix:** Removed Cargo `strip = true` because `wasm-bindgen` warned that `strip = true` erased the `target_features` custom section before `wasm-bindgen` processing. Retained debug/feature sections through `rustc`, then enabled `wasm-pack` `wasm-opt = ["-Oz", "--enable-bulk-memory", "--enable-nontrapping-float-to-int"]`, which optimizes bytecode and strips debug info cleanly *while* preserving `producers` (`125 B`) and `target_features` (`148 B`).
- **Cryptographic Safety Preserved:** Zero bounds checks, C2PA verifiers, or spatial domain tags were weakened or removed.

---

## 2. Measured Before-and-After Binary Sizes & Latencies

| Artifact Variant | Raw Size (Bytes) | `gzip -9` Size (Bytes) | Raw Delta vs Extended `--no-opt` | Notes |
|---|---:|---:|---:|---|
| Pre-extension Baseline (`M07`, `--no-opt`, `strip=true`) | `6,279,042` | `2,198,063` | — | Prior 3-function probe |
| **Extended M08 Core (`--no-opt`, before `wasm-opt`)** | **`8,273,446`** | **`2,499,443`** | Baseline (`0.00%`) | 8 exported endpoints |
| **Extended M08 Core (`-Oz`, after `wasm-opt`)** | **`6,051,468`** | **`2,263,764`** | **`-2,221,978 B` (`-26.86%`)** | **`gzip -9` `-9.43%` (`-235,679 B`)** |
| NodeJS parity target (`pkg-node`, `-Oz`) | `6,051,413` | — | `-26.86%` | Identical optimization flags |

**WASM Section Breakdown (`pkg/cryptolens_wasm_probe_bg.wasm`):**
- `Code` section (`id=10`): `4,364,726 B` (prior `-Oz` build)
- `Data` section (`id=11`): `1,669,071 B` (static ICU/ASN.1/C2PA/error-string tables inside upstream `c2pa-rs`)
- Custom sections (`producers`, `target_features`): `273 B`

**Observed Chrome `158` Compilation & Stage Latencies (`browser_wasm_webgpu_results.json`):**
- WASM module fetch + `WebAssembly.instantiate` initialization: **`46.58 ms` – `53.56 ms`** (`single_thread`: `51.20 ms`, `COOP/COEP`: `46.58 ms`).
- Lazy ONNX Runtime Web loading (`ensureOrtReady`) avoids paying ORT WASM (`~14.8–29.5 MB`) initialization overhead on `fast` profile runs: signed PNG verification in Chrome `fast` profile completed end-to-end (`ingestion 2.5–3.6 ms` + `c2pa 54.8–56.7 ms` + `spatial 5.1–5.9 ms` + `reconcile 3.4–4.7 ms`).
