# CRYPTOLENS — Computational Cost, Latency & Real Process RSS Report (`M07-T14`)

**Host Hardware Measured:** AMD Ryzen 5 5600H CPU (`onnxruntime 1.32.0`, `CPUExecutionProvider`), ~`7.34 GiB` system RAM (`Windows 11`), `target/release/cryptolens-fixtures.exe` (`Rust 1.100.1`).  
**Profiler Ledger:** [`experiments/mission-07/results/privacy_and_cost_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/privacy_and_cost_results.json), [`experiments/mission-07/results/sealed_predictions_v1.lock.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/sealed_predictions_v1.lock.json), and [`experiments/mission-07/results/neural_localization_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/neural_localization_results.json).

---

## 1. End-to-End Cold-Start Orchestrator Profiles (`unload_models_after_stage = True`)

Measured via `analyze_media_four_signal` on `384x384` JPEG bytes (`49,019 B`) capturing **both** Python heap tracking (`tracemalloc`) and true OS process footprint via Win32 `GetProcessMemoryInfo` (`psapi`):

| Profile Mode | Total Latency (ms) | Per-Stage Latencies (ms) | Python `tracemalloc` Peak (MB) | OS Process Working Set After (MB) | OS Peak Working Set (MB) | OS Private Bytes After (MB) |
|---|---:|---|---:|---:|---:|---:|
| **`classical_fast`** (`C2PA` + `ELA` + `Noise`) | **`192.12 ms`** | Ingestion + C2PA `37.11` + Classical `152.59` | `6.237 MB` | `128.92 MB` | **`370.51 MB`** | `806.63 MB` |
| **`classical_plus_trustmark`** (`C2PA` + `TrustMark Q` + `Classical`) | **`1,062.13 ms`** | C2PA `42.46` + TrustMark cold load/dec `845.54` + Classical `169.86` | `6.235 MB` | `129.93 MB` | **`370.51 MB`** | `807.48 MB` |
| **`trufor_research_plus_trustmark`** *(Research-Only)* | **`6,645.35 ms`** | C2PA `48.52` + TrustMark `760.88` + TruFor ONNX `5,677.01` | `7.841 MB` | `129.38 MB` | **`691.34 MB`** | `805.92 MB` |
| **`safire_oss_plus_trustmark`** (`CC-BY-4.0`) | **`31,486.02 ms`** | C2PA `45.09` + TrustMark `702.76` + SAFIRE ONNX `30,005.24` | `219.459 MB` | `74.53 MB` *(post-unload GC)* | **`3,168.07 MB`** | `838.40 MB` |

### Critical Memory Accounting Finding (`tracemalloc` vs. True OS Peak RSS)
- On heavy C++ ONNX Runtime sessions (**`SAFIRE` ViT-B**), Python `tracemalloc` reported only `219.5 MB` (cold) / `220.4 MB` (batch), whereas Win32 `GetProcessMemoryInfo` measured **`3,168.1 MB` (`3.17 GB`)** OS Peak Working Set on a single cold call and **`4,297.8 MB` (`4.30 GB`) Peak Working Set / `10,003.4 MB` Peak Commit** across batched `8`-image inference!
- Calling `del backend; gc.collect()` when `unload_models_after_stage=True` reclaimed live working set cleanly down to `74.5 MB`–`129.4 MB`, preventing cumulative OOM on an 8 GB host.

---

## 2. Warm Batch Amortized Throughput (`N = 1,140` Assets)

| Stage (`N = 1,140` Cohort Run) | Median `p50` (ms) | `p95` (ms) | Mean (ms) | Notes |
|---|---:|---:|---:|---|
| Native Rust `C2PA` CLI verify (`subprocess`) | `17.46` | `27.37` | `18.39` | Cache misses on sealed run |
| `Spatial Merkle` SHA-256 (`32x32` tiles) | `4.82` | `7.45` | `5.03` | Pure local hashing |
| `TrustMark Q` ONNX Decode + Offline Registry | `49.15` | `76.70` | `49.35` | Amortized single verified ORT session (`343.5 MB` batch Peak OS RSS) |
| `Classical Passive` (`ELA` + `NoiseResidual`) | `57.40` | `83.14` | `57.20` | Pure OpenCV/NumPy/PIL |
| `TruFor ONNX` amortized (`N = 60`, `384px`) | — | — | `3,976.31` (nat) | `PeakOS = 862.3 MB` |
| `SAFIRE ONNX` amortized (`N = 8`, `384px`) | — | — | `22,092.26` | `PeakOS = 4,297.8 MB` (requires compact replacement `< 50 MB` for mobile/MV3) |
