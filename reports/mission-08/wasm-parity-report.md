# CRYPTOLENS — Native Rust vs. WebAssembly Parity Report (`M08-T07`, `M08-T09`)

**Primary Skills Applied:** `cryptolens-wasm-webgpu`, `rust-best-practices`, `cryptolens-c2pa-provenance`, `cryptolens-spatial-integrity`, `property-based-testing`, `cryptolens-browser-security`  
**Task Status:** **`PASS [VERIFIED]`**

---

## 1. Extended WASM Verification Core (`experiments/wasm-c2pa-probe/src/lib.rs`)

Compiled with `#![forbid(unsafe_code)]`, pure-Rust `c2pa = "0.92.5"` (`rust_native_crypto`, `default-features = false`), exposing identical bounds and cryptographic logic to native Rust across 8 `wasm-bindgen` entry points:
1. `inspect_media_in_wasm` — bounded container magic/header inspection & exact SHA-256 asset binding
2. `verify_c2pa_in_wasm` & `verify_c2pa_with_options_in_wasm` — C2PA JUMBF/COSE verification, offline trust profile (`research` vs `explicit_user`), validation epoch (`f64` seconds), sidecar manifest bytes
3. `commit_spatial_in_wasm` — canonical EXIF-baked pixel tile Merkle tree construction
4. `verify_spatial_in_wasm` & `verify_c2pa_spatial_in_wasm` — authenticated spatial Merkle proof verification against candidate pixels and signed C2PA parent assertions
5. `reconcile_v2_in_wasm` — paraconsistent Belnap conflict-aware reconciliation + dependency DAG
6. `schedule_plan_in_wasm` — bounded multi-profile scheduler (`fast`, `balanced`, `deep_research`)

All error paths serialize structured `{error: true, code, detail}` JSON via `serde_json::json!` (eliminating JSON-injection/quote bugs) with zero reduced-validation browser shortcuts. Offline browser runs explicitly record `TRUSTED_OFFLINE_UNCHECKED` and `REVOCATION_UNCHECKED_OFFLINE` without remote AIA/OCSP calls.

---

## 2. Verified Exact Canonical JSON Parity

| Verification Surface | Test Gate & Harness | Result |
|---|---|---|
| Trusted & Untrusted C2PA PNG (`sign` -> `verify`) | `pytest tests/test_m08_wasm_parity.py` (`cryptolens-fixtures.exe` vs NodeJS `pkg-node`) | **PASS — exact byte-for-byte JSON equality** |
| Intact & Tampered Spatial Merkle Proof (`32x32` tiles) | `pytest tests/test_m08_wasm_parity.py` | **PASS — exact byte-for-byte JSON equality** |
| `reconcile_v2` & `schedule_plan` | `pytest tests/test_m08_wasm_parity.py` | **PASS — exact byte-for-byte JSON equality** |
| Live Google Chrome `158` Web Worker (`single_thread` & `COOP/COEP`) | `scripts/run_m08_browser_and_wasm_bench.py all` (`experiments/mission-08/results/browser_wasm_webgpu_results.json`) | **PASS — Chrome Worker `c2pa` & `spatial` match Native Rust verbatim; `selective_decision = VERIFIED_PROVENANCE`** |
| Malformed PNG (missing `IEND`) & `BigInt` bug fix | Chrome Playwright + Node parity (`validation_epoch_secs: f64` fix caught by failing `TypeError: Cannot convert 0 to a BigInt`) | **PASS — rejected cleanly with `INGESTION_ERROR` inside worker** |

---

## 3. Worker-Isolated Execution (`web/src/protocol.ts`, `web/src/worker.ts`)

- Dedicated ESM Web Worker offloads all WASM & ONNX work from the UI thread using transferable `ArrayBuffer` ownership, `requestId` correlation, live stage progress events, bounded queue (`maxQueueSize = 4` -> `QUEUE_FULL`), `AbortController` + worker termination reset (`CANCELLED`), and explicit handling of `crossOriginIsolated = false` (`single_threaded_fallback`) vs `true` (`shared_memory_multi_thread`).
