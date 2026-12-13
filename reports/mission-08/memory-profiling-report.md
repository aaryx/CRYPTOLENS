# Mission 08 Memory Profiling & Resource Bounding Report (`M08-T15`, `M08-T18`)

**Date:** 2026-12-13  
**Hardware Context:** AMD Ryzen 5 5600H · ~8 GB System RAM (`7.21 GB` usable Windows host) · NVIDIA RTX 3050 Laptop GPU (`4 GB` VRAM, blocked for Chrome WebGPU).  
**Measurement Method:** Isolated clean subprocess per profile (`experiments/mission-08/runners/measure_os_memory_bounds.py`) recording both Python heap (`tracemalloc.get_traced_memory()`) AND native OS process counters (`Win32 GetProcessMemoryInfo`: `WorkingSetSize`, `PeakWorkingSetSize`, `PrivateUsage`, `PeakPagefileUsage`), strictly distinguishing Python object allocations from native ONNX Runtime C++ arena buffers.

---

## 1. Key Diagnostic Discovery (`tracemalloc` vs Native OS Peak Working Set)

Relying solely on Python `tracemalloc` drastically under-reports ML memory consumption on 8 GB hosts (typically reporting `16.7–220.5 MB` while ONNX Runtime's C++ `CPUArenaAllocator` and memory-pattern pre-allocator hold `958–5,510 MB` of native OS commit/working set). Mission 08 measured every profile with Win32 `GetProcessMemoryInfo` in clean isolated subprocesses.

---

## 2. Measured Profile Memory Footprints (`os_memory_bounds_results.json`)

| Profile | Python `tracemalloc` Peak (MB) | Steady OS Working Set (MB) | Peak OS Working Set (MB) | Private Bytes (MB) | Peak Commit (MB) | Verdict / Reduction vs Unoptimized |
|---|---:|---:|---:|---:|---:|---|
| `fast_profile_e2e` | `13.55` | `91.15` | **`107.88`** | `775.36` | `792.48` | Safe everywhere (`FAST` profile) |
| `trustmark_fp32` (tuned no-arena) | `2.14` | `231.68` | **`336.34`** | `914.52` | `1,018.88` | Bounded `BALANCED` footprint |
| `trufor_base_arena` (`intra=1, arena=on`) | `16.74` | `945.08` | `958.10` | `2,158.34` | `2,173.01` | Baseline arena hoarding |
| `trufor_tuned_noarena` (`intra=4, arena=off`) | `16.74` | `389.85` (`-58.7%`) | **`702.79`** (`-26.65%`) | `1,071.32` (`-50.36%`) | `1,385.16` | **Accepted FP32 default** |
| `trufor_int8_noarena` (`MatMul/Gemm INT8`) | `16.75` | `253.09` | **`657.16`** (`-31.41%`) | `933.97` (`-56.73%`) | `1,339.14` | Lowest TruFor footprint |
| `trufor_tiled_2048px` (`512x512` stride-384) | `160.68` | `389.68` | **`745.94`** | `1,071.60` | `1,428.77` | Bounded 20-tile `2048x1536` scan (`< 750 MB` WS!) |
| `safire_base_arena` | `220.55` | `3,784.51` | `3,887.75` | `5,510.34` | `5,614.94` | Pagefile thrashing on 8 GB RAM |
| `safire_tuned_noarena` | `220.55` | **`497.06`** (`-86.87%`) | `3,696.26` (`-4.93%`) | **`1,209.56`** (`-78.05%`) | `4,383.54` | Still heavy transient peak (`3.70 GB` WS); must stay `DEEP_RESEARCH` only |
| `simultaneous_tm_plus_trufor` (co-resident) | `16.76` | `1,080.45` | `1,093.45` | `2,295.51` | `2,310.21` | Avoid co-resident model caching |
| `sequential_unload_tm_plus_trufor` | `16.76` | **`100.79`** (`-90.67%`) | **`712.04`** (`-34.88%`) | **`782.60`** (`-65.91%`) | `1,395.59` | Enforced via `unload_all()` + scheduler budget |

Plot artifact: [`experiments/mission-08/plots/fig2_os_memory_bounds.png`](../../experiments/mission-08/plots/fig2_os_memory_bounds.png).

---

## 3. Scheduler & Decompression-Bomb Memory Enforcement (`M08-T06`, `M08-T18`)

- **Pre-decode container dimension & byte caps (`RuntimeResourceLimits`)**:
  - `FAST`: max `4096x4096`, `16 MP`, `128 MB` model budget, `0` GPU buffers.
  - `BALANCED`: max `4096x4096`, `16 MP`, `512 MB` model budget, `256 MB` GPU cap.
  - `DEEP_RESEARCH`: max `6144x6144`, `24 MP`, `4,096 MB` model budget, `512 MB` GPU cap.
- **Confirmed edge-case hardening (`tests/test_m08_forensics_tiling_and_bounds.py`)**:
  - Pixel-bomb inputs exceeding `MAX_DECODED_BYTES` / `max_total_pixels` fail fast cleanly without uncontrolled PIL allocation.
  - Overlapping sliding-window `run_trufor_tiled` caps `2048x1536` (`3.15 MP`, `20` tiles) at **`745.94 MB` Peak Working Set** (`389.68 MB` steady WS).
  - Sequential stage unloading (`unload_session` / `unload_all`) reclaims C++ allocator memory down to **`100.79 MB`** resident working set between `TrustMark` and `TruFor` (`-90.67%` vs simultaneous residency).
- **Remaining Hardware Limitation**: `SAFIRE` still requires **`3.70 GB` transient peak OS working set** during encoder forward pass even with arena disabled; consequently `SAFIRE` remains restricted to `DEEP_RESEARCH` only and excluded from browser ORT WASM (`4 GB` 32-bit `wasm32` address space limit).
