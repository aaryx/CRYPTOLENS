# M12-T23: End-to-End Product Performance, OS Memory Footprint & Zero-Egress Privacy Report

- **Task ID**: `M12-T23`
- **Status**: `COMPLETED` (`[VERIFIED]`)
- **Primary Skills**: `cryptolens-privacy-engineering`, `cryptolens-reproducibility`, `verification-before-completion`
- **Artifact**: [m12_e2e_perf_and_privacy.json](file:///d:/Project/CRYPTOLENS/experiments/mission-12/m12_e2e_perf_and_privacy.json) (staged at `research/evaluation/m12_e2e_perf_and_privacy.json`)
- **Platform**: Windows (`win32`), `amd64`, Python 3.14 + `onnxruntime` CPU EP (`intra_op_threads=4`, `enable_cpu_mem_arena=False`, `enable_mem_pattern=False`), Release Rust CLI `target/release/cryptolens.exe`.

## 1. End-to-End CLI & Python Pipeline Latencies (`N=10` Warm/Cold Trials, `N=3`/`N=5` for TruFor)

| Path / Pipeline Stage | Scale / Profile | `n` | Cold First (ms) | Median (ms) | Mean (ms) | p95 (ms) | Notes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `cryptolens.exe verify C.jpg` | `--profile fast --json` (`2048x1365`) | 10 | `74.49` | **`16.48`** | `22.32` | `48.74` | Signed C2PA JPEG, `exit=0` |
| `cryptolens.exe verify sample1.png` | `--profile fast --json` | 10 | `14.15` | **`11.14`** | `11.37` | `13.32` | Unsigned PNG, `exit=0` |
| `cryptolens.exe verify ...splice.mp4` | `--profile balanced --json` (`96f`, `426x240`) | 10 | `21.54` | **`15.15`** | `15.72` | `19.43` | Signed C2PA + BMFF MP4, `exit=0` |
| Classical `ELA + NoiseResidual` | `512px` CPU Python | 10 | `61.04` | `49.31` | `50.24` | `56.20` | Built-in Apache-2.0 |
| `TrustMark Q` Decode | CPU ONNX (`2048x1365` rescaled internally) | 10 | `55.55` | **`41.55`** | `43.60` | `53.48` | MIT ONNX weights |
| `TruFor` (`[RESEARCH-ONLY]`) | `512px` resized PNG (`canonicalize_for_forensics`) | 5 | `4,717.40` | `3,414.92` | `3,716.34` | `4,506.59` | Research-Only isolated |
| `TruFor` (`[RESEARCH-ONLY]`) | Native `2048x1365` JPEG (`canonicalize_for_forensics`) | 3 | `99,315.53` | `92,802.92` | `93,539.64` | `98,664.27` | Non-downscaled heavy ViT cost |

## 2. True Win32 OS Memory Profile (`K32GetProcessMemoryInfo` / `PROCESS_MEMORY_COUNTERS_EX`)

Measured after explicit 64-bit `HANDLE` return typing (`ctypes.WinDLL('psapi').GetProcessMemoryInfo` verified non-failing):

| Stage | Current Working Set (MiB) | Peak Working Set (MiB) | Private Usage (MiB) |
| --- | ---: | ---: | ---: |
| Python Baseline (with imports loaded) | `69.684` | `69.691` | `759.543` |
| After `TrustMark Q` Decode (`del wm`) | `120.445` | `340.883` | `802.316` |
| During `TruFor` (`2048x1365` Full-Res CPU, Arena Off) | `275.211` | **`3,818.891`** (`3.73 GiB`) | `1,110.742` |
| After `forensic.unload_all()` | **`48.859`** | `3,818.891` | `822.652` |

### Key Resource Engineering Takeaways
1. **Native CLI Sub-20ms Core**: Native Rust provenance + bounded BMFF/JPEG/PNG inspection completes within `11.1–16.5 ms` median (`<49 ms` p95), suitable for interactive desktop and browser UX without spawning neural engines.
2. **TrustMark Q Practical Footprint**: Soft-binding extraction adds only `41.55 ms` median CPU time and peaks at `340.88 MiB` working set.
3. **Full-Resolution `TruFor` Memory Spike**: Un-downscaled `2048x1365` inference spikes OS `PeakWorkingSetSize` to `3,818.89 MiB` (`3.73 GiB`) and takes `92.80 s` median even with ORT memory arena disabled (`~27.2x` slower than `512px` at `3,414.92 ms`), whereas `unload_all()` cleanly returns settled working set to `48.86 MiB`. This directly justifies Mission 08's scheduler gating (`DEEP_RESEARCH` memory limits & bounded resolution warnings) on 8 GB hosts.

## 3. Empirical Offline Zero-Egress Verification

During the full execution of `Classical ELA+Haar`, `TrustMark Q`, and `TruFor` with active monkey-patched network traps (`socket.create_connection` and `socket.getaddrinfo`):
- **Attempted outbound socket / DNS calls**: **`0`** (`zero_network_calls_confirmed = true`).
- Paired with Mission 12 Track `E1` CLI checks (`40` official `c2pa-rs` fixtures including `cloud.jpg`, `cloudx.jpg`, `ocsp.jpg`, and `libpng-test_with_url.png` returning zero remote HTTP manifest/CRL fetches), local offline containment holds across both native Rust and Python runtimes.
