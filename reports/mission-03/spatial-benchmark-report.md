# Spatial Localization Benchmark & Performance Report (`M03-T12` / `M03-T13`)

**Primary Skills:** `experimental-design`, `statistical-analysis`, `scientific-critical-thinking`, `cryptolens-reproducibility`, `rust-best-practices`  
**Harness & Raw Data:** [run_spatial_benchmark.py](../../experiments/spatial-benchmark/run_spatial_benchmark.py), [tile_size_benchmark.csv](../../experiments/spatial-benchmark/tile_size_benchmark.csv), [spatial_benchmark_results.json](../../experiments/spatial-benchmark/spatial_benchmark_results.json), [spatial_tile_tradeoff.png](../../experiments/spatial-benchmark/spatial_tile_tradeoff.png)

## 1. Benchmark Methodology & Disclosure

- **Controlled Synthetic Reference Setup**: `512x512` RGBA8 PNG (`1,048,576` raw pixels) with a `20x20` (`400` px, `0.15%`) pixel splice; `1024x1024` (`N=10`) and `2048x1536` (`10,844,975 B` compressed PNG, `N=5`) high-resolution profiling on Windows 11 (`AMD64`, ~7.34 GiB RAM host).
- **Methodological Boundaries**:
  1. Tile localization requires an authenticated reference commitment; **it does not replace passive image forensics when no reference exists**.
  2. Evaluating pixel-expanded tile IoU measures spatial bounding precision against `20x20` ground truth, NOT semantic detection accuracy on unconstrained wild photography.
  3. Unknown regions in partial selective proofs remain explicitly tracked (`unknown_tile_count`) rather than omitted to artificially inflate precision.

## 2. Tile-Size Sweep Results (`512x512` Local Edit, `1024x1024` Scaling)

| Tile Size | Tree Size (`512x512`) | Pixel IoU (`20x20` edit) | Tile-Expanded F1 | Granularity Error | Full Proof Bundle (B) | Selective 1-Tile Proof (B) | Decode Med (ms) | Commit Med (ms) | Verify Med / P95 (ms, `512`) | Verify Med (ms, `1024`) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **8x8** | 4,096 | 0.6944 | 0.8197 | 0.0007 | 303,731 | 1,990 | 2.957 | 2.953 | 4.944 / 5.562 | 20.455 |
| **16x16** | 1,024 | 0.3906 | 0.5618 | 0.0024 | 76,405 | 1,788 | 2.907 | 1.198 | 1.637 / 1.708 | 6.745 |
| **32x32** | 256 | 0.3906 | 0.5618 | 0.0024 | 19,572 | 1,583 | 2.985 | 0.701 | 0.798 / 0.851 | 3.332 |
| **64x64** | 64 | 0.0977 | 0.1779 | 0.0141 | 5,361 | 1,376 | 2.885 | 0.583 | 0.592 / 0.639 | 2.473 |
| **128x128** | 16 | 0.0244 | 0.0477 | 0.0610 | 1,811 | 1,174 | 3.029 | 0.564 | 0.546 / 0.574 | 2.226 |

*(In all 5 full-leaf runs, `pixel_recall = 1.0` and `spatial_coverage = 1.0`. Under the same reference availability, exact full-pixel difference achieves IoU = `1.0` at full raw reference transport cost `1,048,576 B`, whereas `32x32` Merkle full leaves achieve `0.3906` IoU in `19,572 B` — a `98.1%` transport reduction — and `8x8` achieves `0.6944` IoU in `303,731 B`.)*

## 3. Regime Separation Summary (`tile_size = 32x32`)

1. **Exact Pixel Edit (`20x20`)**: `1` tile localized (`32x32` aligned inside `140..160, 100..120` -> wait: `128..160`, `96..128`), IoU `0.3906`, `0` false-positive tiles outside edited patch.
2. **Benign PNG Recompression (`compress_level = 9`)**: `0` mismatched tiles (`false_alarm_rate = 0.0`). Canonical pixel profile ignores benign lossless container/zlib changes.
3. **Lossy JPEG Recompression (`Q=85` vs PNG reference)**: Cleanly rejected as `geometry_compatible = false` (`rgba8-exif-baked-zune-jpeg-v1 != rgba8-exif-baked-lossless-v1`, `256` unknown tiles), avoiding false tile-localization claims across incompatible codecs.
4. **Partial Selective Proof (`64 / 256` tiles)**: `spatial_coverage = 0.25`, `1` localized mismatch, **`192` tiles explicitly preserved as `UNKNOWN_REGION`**.

## 4. Resource Optimization & High-Resolution Profiling (`M03-T13`)

- **Scratch Buffer Reuse**: `compute_tile_leaves` reuses a single tile byte scratch vector across all tiles (`MAX_SPATIAL_TILES = 65,536`), eliminating `O(T)` temporary heap allocations.
- **Bounded `2048x1536` Profile (`64x64`, `768` tiles, `N=5` runs)**:
  - Compressed PNG file size: `10,844,975` bytes
  - PNG Decode median: `35.664 ms`
  - Merkle Commit median: `7.992 ms`
  - Full Leaf Verify median: `7.927 ms`
  - Measured OS Peak Process Working Set (`PeakWorkingSetSize`): **`52.29 MiB`** (`0.64%` of host `8 GiB` RAM budget), confirming decode time (`~82%` of total end-to-end runtime) dominates hashing cost cleanly without unsafe memory allocation.
