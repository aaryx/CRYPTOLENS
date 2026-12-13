# Mission 08 Performance Benchmark & Effect-Size Report (`M08-T19`, `M08-T20`)

**Date:** 2026-12-13  
**Hardware Context:** AMD Ryzen 5 5600H (12 logical threads), ~8 GB RAM (`7.21 GB` Windows host), NVIDIA RTX 3050 Laptop GPU (`4 GB` VRAM, browser WebGPU `BLOCKED`).  
**Corpus Separation:** All neural timing, accuracy, and memory experiments use exclusively `datasets/mission-08/dev-corpus-manifest.json` (`12` source clusters / `57` items; zero SHA-256 / title overlap vs Mission 07, minimum pHash Hamming distance `16`).  
**Sources:**  
- [`experiments/mission-08/results/paired_runtime_benchmarks.json`](../../experiments/mission-08/results/paired_runtime_benchmarks.json)
- [`experiments/mission-08/results/model_and_memory_results.json`](../../experiments/mission-08/results/model_and_memory_results.json)
- [`experiments/mission-08/results/browser_wasm_webgpu_results.json`](../../experiments/mission-08/results/browser_wasm_webgpu_results.json)
- Plots: [`fig1_latency_comparison.png`](../../experiments/mission-08/plots/fig1_latency_comparison.png), [`fig2_os_memory_bounds.png`](../../experiments/mission-08/plots/fig2_os_memory_bounds.png), [`fig3_pareto_speed_vs_accuracy.png`](../../experiments/mission-08/plots/fig3_pareto_speed_vs_accuracy.png)

---

## 1. Paired Cryptographic & Spatial Fast-Path Benchmarks (`N = 10` Signed PNGs)

Comparing the baseline Python four-signal `FAST` orchestrator (`analyze_media_four_signal` with C2PA + Spatial + Classical enabled, which shells out to `cryptolens-fixtures` per check) against direct Native Rust CLI execution (`cryptolens-fixtures spatial-verify-c2pa`) and in-process Rust library latency (`spatial-bench` / `bench`, `N = 15`):

| Runtime Path | Median (ms) | Mean (ms) | p95 (ms) | Bootstrap 95% CI (ms) | Paired Comparison |
|---|---:|---:|---:|---|---|
| **Python Orchestrator `FAST` (end-to-end)** | `29.969` | `30.062` | `32.474` | `[29.591, 31.419]` | Baseline |
| **Native Rust CLI (`spatial-verify-c2pa` wall)** | **`19.074`** | `19.083` | `20.524` | `[18.388, 19.802]` | **`1.571x` faster** ($W = 0.0, p = 0.00195$, two-sided Wilcoxon) |
| **Native Rust In-Process C2PA (`bench`)** | **`0.637`** | `0.759` | `1.216` | `[0.621, 0.666]` | Zero subprocess startup overhead |
| **Native Rust In-Process Spatial (`spatial-bench`)** | **`0.037`** | `0.039` | `0.043` | `[0.037, 0.038]` | Sub-millisecond SHA-256 Merkle check |
| **Chrome Browser WASM (`headless_coop_coep_isolated`)** | `108.50` total (`51.26` C2PA + `5.69` spatial + `45.59` init + `3.59` reconcile) | — | — | Single sample per run | Zero network egress; exact parity |

---

## 2. Paired Native Neural Benchmarks (`N = 12` Disjoint Dev Corpus Items, Isolated Subprocesses)

| Pipeline / Variant | Median (ms) | Mean (ms) | p95 (ms) | Bootstrap 95% CI (ms) | Speedup vs Baseline & Wilcoxon |
|---|---:|---:|---:|---|---|
| **TruFor FP32 Unoptimized** (`intra=1, arena=on, basic`) | `8,019.21` | `8,030.91` | `8,281.71` | `[7,897.16, 8,139.89]` | Reference baseline |
| **TruFor FP32 Tuned** (`intra=4, arena=off, all`) | **`6,622.50`** | `6,727.70` | `7,088.24` | `[6,449.07, 7,052.60]` | **`-17.42%`** ($W = 0.0, p = 0.000488$) |
| **TruFor Dynamic INT8** (`MatMul/Gemm`, `intra=4, arena=off`) | **`5,728.70`** | `6,172.68` | `8,183.88` | `[5,695.21, 5,820.52]` | **`-28.56%` vs Base** ($W = 12.0, p = 0.0342$); **`-13.50%` vs Tuned** (`-54.6%` disk) |

*(Note: `run_m08_paired_fastpath_bench.py` recorded one slow initial `10,496.05 ms` pass on the first image of `int8` due to ONNX dynamic quantization kernel warmup despite warm priming, stabilizing at `5,666.79–6,292.11 ms` on items 1–11; in `model_and_memory_results.json` fixed single-image warm series, medians were `7,864.87 ms -> 6,253.74 ms (-20.5%) -> 5,368.09 ms (-31.7%)`.)*

### Other Neural Models (`model_and_memory_results.json` & `browser_wasm_webgpu_results.json`)

| Model / Environment | Baseline Median (ms) | Tuned / Optimized Median (ms) | Measured Delta | Outcome |
|---|---|---|---|---|
| **SAFIRE (`CC-BY-4.0`, CPU)** | `100,849.58` | **`16,514.32`** | **`6.11x` faster (`-83.6%`)** | **Accepted** (exact F1 `0.8879` preserved) |
| **TrustMark Q (`Apache-2.0`, CPU)** | `30.74` (`decoder_Q.onnx`) | `37.84` (`decoder_Q_ort_opt.onnx`) | `+23.1%` slower + `2.0x` larger | **Rejected** |
| **TrustMark Q (Browser ORT WASM, Chrome `158` COOP/COEP)** | `123.48` (`tensorReuse=false`) | **`101.29`** (`tensorReuse=true`) | **`-17.97%` faster** (`-25.28%` in Vulkan probe: `133.55 -> 99.79 ms`) | **Accepted** |
| **TruFor Tiled High-Res (`2048x1536`, 20 tiles)** | `512px` crop: missed (`0.039 / 0.030`) | `100,214 / 107,627 ms` (`0.9992 / 0.9395`) | Recovers peripheral splices cleanly | **Accepted for `DEEP_RESEARCH`** |

---

## 3. Honest Negative & Blocked Outcomes Preserved (`Rule 13`)

1. **Hardware WebGPU Speedup (`M08-T11` / `T12`):** `BLOCKED / NOT_VERIFIED` — Chrome `158` on this Windows host exposed either `null` or `Microsoft WARP` (`arch="warp"`), never hardware RTX 3050 compute.
2. **TrustMark Q INT8:** `INVALID_GRAPH` on `tensor(float16)` node `/decoder/Flatten_output_0` — rejected cleanly.
3. **Interactive Real-Time Browser Localization:** With hardware WebGPU blocked and dense `TruFor` CPU requiring `~5.7–6.6 s` (`640x480`) to `~100 s` (`2048px` tiled), sub-second pixel manipulation localization on CPU remains physically unrealized in Mission 08.
