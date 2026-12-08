# Performance Benchmark Report (`M02-T15`)

## Experimental Design and Limitations

- **Harness**: [run_benchmarks.py](../../experiments/c2pa-benchmarks/run_benchmarks.py) -> [benchmark_results.json](../../experiments/c2pa-benchmarks/benchmark_results.json)
- **Environment**: `Windows-11-10.0.26300-SP0`, `AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD`, Python `3.14.3`
- **Compared paths**:
  1. `rust_in_process`: `cryptolens-fixtures bench --iterations 15` (pure in-process verification + JSON serialization timings separated)
  2. `rust_cli_subprocess`: `cryptolens-fixtures verify` (`1` cold + `15` warm subprocess calls)
  3. `c2patool_subprocess`: `c2patool 0.29.0` (`1` cold + `15` warm subprocess calls)
  4. `c2pa_python_in_process`: `c2pa-python 0.39.1` (`1` cold + `15` warm calls)
- **Methodological Disclosure**: All compared C2PA validators wrap upstream `c2pa-rs` (`0.92.5` in `cryptolens-fixtures`); latency differences reflect IPC overhead, JSON/DOM projection, policy normalization, and bounding rather than an independent C2PA parser implementation.

## Manifest Size Overhead

| Asset Profile | Unsigned Size | Signed Size | Manifest Overhead |
| :--- | ---: | ---: | ---: |
| Small synthetic JPEG (`128x128`) | 2,257 B | 44,567 B | 42,310 B |
| Large JPEG (`2048x1536`) | 248,052 B | 300,791 B | 52,739 B |

## Verification Latency Summary (`N = 15` warm runs per fixture)

| Fixture | Rust In-Process Median (p95, IQR) | Serialization Median | Rust CLI Subprocess Median | `c2patool` CLI Median | `c2pa-python` In-Process Median | Outcome (`rust_in_process`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `unsigned_5kb_jpg` (2,257 B) | 0.045 ms (0.060, 0.006) | 0.042 ms | 8.540 ms | 13.073 ms | 0.322 ms | `NO_PROVENANCE` |
| `signed_small_jpg` (44,567 B) | 1.643 ms (2.082, 0.126) | 0.136 ms | 13.778 ms | 21.290 ms | 1.883 ms | `VERIFIED_PROVENANCE` |
| `signed_2hop_jpg` (225,815 B) | 6.356 ms (8.095, 1.115) | 0.159 ms | 18.817 ms | 22.170 ms | 5.361 ms | `VERIFIED_PROVENANCE` |
| `malformed_jumbf_jpg` (44,567 B) | 0.157 ms (0.175, 0.011) | 0.044 ms | 8.736 ms | 12.924 ms | 0.330 ms | `INVALID_PROVENANCE` |
| `pixel_bomb_45b_png` (45 B) | *Fail-closed pre-C2PA* | *N/A* | 8.817 ms (exit 1) | 14.343 ms (exit 1) | 0.303 ms (`cold_ok: false`) | Rejected by bounded PNG header parser |
| `signed_large_2048x1536_jpg` (300,791 B) | 1.981 ms (2.444, 0.417) | 0.138 ms | 13.946 ms | 20.209 ms | 2.397 ms | `UNTRUSTED_SIGNER` *(signed by ephemeral bench CA outside Research anchor file)* |

## Observations

1. **In-process Rust speed & overhead isolation**: Unsigned JPEG ingestion + scan completes in `0.045 ms` median; single-manifest signed JPEG verification completes in `1.643 ms` median (`1.981 ms` on 300 KB 2048x1536 JPEG) with deterministic canonical serialization adding only `0.136–0.159 ms`.
2. **Fail-closed header guard**: `pixel_bomb_45b_png` (`100000x100000` header) is rejected cleanly in bounded ingestion (`exit 1` in `8.817 ms` warm CLI time, vs `14.343 ms` in `c2patool`) before reaching any decoder allocation.
3. **Subprocess vs in-process**: Spawning the Windows CLI adds ~`8.5–12.5 ms` process startup overhead compared to in-process invocation, supporting library-level reuse (`cryptolens-provenance` / WASM worker) for batch workflows.
