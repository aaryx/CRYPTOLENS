# Mission 08 Model Optimization Report (`M08-T13`)

**Date:** 2026-12-13  
**Corpus Boundary:** Strictly isolated Mission 08 optimization development corpus (`datasets/mission-08/dev-corpus-manifest.json`, `12` source clusters, `57` items, `0` SHA-256 / `0` title overlap vs Mission 07 confirmatory corpus, minimum 64-bit pHash Hamming distance `16`).  
**Tolerance Lock:** `experiments/mission-08/config/optimization_tolerances.json` (`cryptolens.m08_optimization_tolerances.v1`, predeclared prior to evaluating candidates).

---

## 1. Session-Level Execution Tuning (`src/cryptolens_ref/forensics/backend.py`)

Updated `OfflineForensicOnnxBackend` defaults (`M08-T13` / `M08-T15`) without altering model weights or network isolation:

- `intra_op_threads = 4` (replacing unconstrained multi-thread / unpinned defaults)
- `enable_cpu_mem_arena = False` (disabling ONNX Runtime's persistent arena hoarding on 8 GB hosts)
- `enable_mem_pattern = False` (eliminating multi-gigabyte speculative tensor pre-allocation under variable spatial input shapes)
- `graph_optimization_level = "all"` (`ORT_ENABLE_ALL`)
- Explicit `unload_session(model_id)` and `unload_all()` lifecycle controls plus overlapping `512x512` sliding-window tiling (`run_trufor_tiled`, stride `384`).

---

## 2. Artifact Inventory & Measured Graph Characteristics

Source truth: [`experiments/mission-08/results/model_and_memory_results.json`](../../experiments/mission-08/results/model_and_memory_results.json) (gitignored raw optimized binaries staged strictly in `data/raw/m08_optimized_models/`).

| Artifact Role | Filename | License / Tier | Size (MB) | Nodes | Initializers | Decision |
|---|---|---|---:|---:|---:|---|
| `trustmark_fp32_ref` | `decoder_Q.onnx` | Apache-2.0 | `45.205` | `132` | `108` | **Retained baseline** |
| `trustmark_fp32_ort_opt` | `decoder_Q_ort_opt.onnx` | Apache-2.0 | `90.383` | `60` | `109` | **Rejected** (`2.0x` larger, slower CPU latency: `37.84 ms` vs `30.74 ms`) |
| `trustmark_int8_dyn` | `decoder_Q_int8_dyn.onnx` | Apache-2.0 | `45.022` | `137` | `110` | **Rejected** (`INVALID_GRAPH`: `DynamicQuantizeLinear` received `tensor(float16)` at `/decoder/Flatten_output_0`) |
| `trufor_fp32_ref` | `trufor_research_v1.onnx` | `[RESEARCH-ONLY]` | `262.935` | `5,391` | `858` | **Retained baseline** (with session tuning) |
| `trufor_int8_dyn` | `trufor_research_v1_int8_dyn.onnx` | `[RESEARCH-ONLY]` | `119.344` | `6,199` | `1,262` | **Accepted candidate** (`-54.6%` size, passes all tolerances) |
| `safire_enc_fp32_ref` | `safire_encoder_v1.onnx` | CC-BY-4.0 | `355.000` | `3,423` | `199` | **Tuned session retained** (`6.11x` CPU speedup) |
| `safire_dec_fp32_ref` | `safire_decoder_v1.onnx` | CC-BY-4.0 | `15.720` | `1,001` | `136` | **Tuned session retained** |

---

## 3. Isolated-Process Accuracy, Size, and Speedup Summary

1. **TrustMark Variant Q (`decoder_Q.onnx`)**
   - Baseline FP32: median **`30.7375 ms`** (`[26.8406, 33.1891]` 95% bootstrap CI), `load_ms = 202.58 ms`.
   - ORT Offline Pre-optimized (`decoder_Q_ort_opt.onnx`): median **`37.8393 ms`** (`[34.6950, 43.1793]`, `+23.1%` slower), size **`90.383 MB`** (`2.0x` bloated due to NCHWc tensor re-packing constants) -> **Rejected**.
   - Dynamic INT8 (`decoder_Q_int8_dyn.onnx`): failed ORT graph type validation cleanly without silent fallback -> **Rejected**.
   - Browser ORT WASM warm improvement (`web/src/worker.ts`): enabling explicit `tensorReuse` (`ort.env.wasm` pooled Float32 tensor reuse without per-call JS reallocation) reduced headless Chrome WASM median inference from **`123.48 ms`** (`headless_coop_coep_isolated`) / **`133.55 ms`** (`chrome_vulkan_webgpu_probe`) down to **`101.29 ms`** (`-17.97%`) / **`99.79 ms`** (`-25.28%`).

2. **TruFor (`trufor_research_v1.onnx`, `[RESEARCH-ONLY]` tier)**
   - Unoptimized baseline (`intra_op=1, arena=True, graph_opt=basic`): median **`7,864.87 ms`** (`95% CI [7,820.65, 7,969.93]`), `262.94 MB`.
   - Session-tuned FP32 (`intra_op=4, arena=False, graph_opt=all`): median **`6,253.74 ms`** (`-20.5%`, `95% CI [6,215.90, 6,313.02]`), `0.0` image-score & pixel-map MAE -> **Retained & set as default**.
   - Dynamic INT8 `MatMul/Gemm` (`trufor_research_v1_int8_dyn.onnx`): **`119.34 MB`** (`-54.6%` disk footprint), median **`5,368.09 ms`** (`-31.7%` vs unoptimized base, `-14.2%` vs tuned FP32; `95% CI [5,340.68, 5,386.54]`), `image_score_mae = 0.00584`, `pixel_map_mae = 0.00228`, F1 `0.9907` -> **Accepted for opt-in research quantization** (note: `model-lock.json` retains FP32 as default verified lock entry while storing INT8 verification metrics offline).

3. **High-Resolution Overlapping Tiling (`M08-T13` Architectural Accuracy Fix)**
   - Evaluated on `2048x1536` peripheral splices (`m08_dev_000_highres`, `m08_dev_001_highres`):
     - Center-crop `512x512` completely missed peripheral splices: scores **`0.0390`** and **`0.0304`**.
     - Overlapping `512x512` stride-`384` `run_trufor_tiled` (`20` tiles): scores **`0.9992`** (`pixel F1 = 0.9300`, `AUROC = 1.0000`) and **`0.9395`** (`pixel F1 = 0.8094`, `AUROC = 0.9998`), at expected `100.2s`–`107.6s` multi-tile CPU wall time (`~5.0–5.4s/tile`).
   - On `640x480` medium controls, `run_trufor_tiled` closely tracks un-tiled single-pass output: boundary `MAE = 0.0012`, `F1` delta `+0.0005`.

4. **SAFIRE (`safire_encoder_v1.onnx` + `safire_decoder_v1.onnx`, `CC-BY-4.0`)**
   - Unoptimized baseline: median **`100,849.58 ms`** (`40.15s–124.48s` CI due to extreme arena pagefile thrashing on 8 GB RAM).
   - Session-tuned (`intra_op=4, arena=False, mem_pattern=False, graph_opt=all`): median **`16,514.32 ms`** (**`6.11x` faster**, `-83.6%`, tight `95% CI [16,114.31, 16,558.25]`), identical detection scores (`[0.05476, 0.52346, 0.27370, 0.84245]`) and identical `mean_pixel_f1 = 0.8879`.

---

## 4. Negative & Rejected Candidates Preserved (`Rule 13`)

| Candidate | Outcome | Recorded Cause |
|---|---|---|
| `decoder_Q_ort_opt.onnx` | **Rejected** | NCHWc weight expansion doubled file size (`45.21 MB -> 90.38 MB`) and regressed CPU latency (`30.74 ms -> 37.84 ms`). |
| `decoder_Q_int8_dyn.onnx` | **Rejected** | TrustMark ONNX contains mixed `float16` activations (`/decoder/Flatten_output_0`), violating `DynamicQuantizeLinear` input type constraints (`INVALID_GRAPH`). |
| Compact `<50 MB` OSS localizer (`Apache-2.0 / MIT`) | **Not provisioned in M08** | Remain open scope outside M08 local optimization; existing `TrustMark Q` (`45.2 MB`) & `SAFIRE` (`CC-BY-4.0`, `370.7 MB` total) remain clearly separated from `[RESEARCH-ONLY]` `TruFor` (`262.9 MB` FP32 / `119.3 MB` INT8). |
