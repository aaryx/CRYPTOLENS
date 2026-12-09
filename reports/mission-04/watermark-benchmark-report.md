# CRYPTOLENS Mission 04 — Watermark Robustness, Imperceptibility & Performance Benchmark Report (`M04-T11`, `M04-T12`)

**Primary Skills:** `cryptolens-adversarial-testing`, `cryptolens-watermarking`, `experimental-design`, `statistical-analysis`, `cryptolens-reproducibility`

## 1. Visual Imperceptibility Comparison (`256x256` Clean PNG Encoding)

| Backend | PSNR (dB) | SSIM | Max Pixel Delta | Model Disk Size |
|---|---|---|---|---|
| **TrustMark Variant Q ONNX (`strength=1.0`)** | **`44.64`** | **`0.9943`** | `10` / 255 | `61.72 MiB` (`encoder_Q` + `decoder_Q`) |
| **Classical 8x8 DCT-QIM (`delta=28.0`)** | `43.82` | `0.9975` | `8` / 255 | `0.0 MiB` (pure NumPy/SciPy math) |

> **Perceptual Caveat:** PSNR and SSIM alone do not prove human perceptual invisibility across arbitrary content domains (smooth sky gradients vs high-frequency textures).

## 2. Strength Trade-Off (`TrustMark Q`, JPEG `Q=75` & Blur `sigma=1.2`)

| Strength | Clean PSNR (dB) | Clean SSIM | Max Delta | JPEG `Q=75` Recovered | Blur `sigma=1.2` Recovered |
|---|---|---|---|---|---|
| `0.50` | `50.23` | `0.9984` | `5` | **False** (failed ECC/margin) | **True** (`BER 0.0`) |
| `0.75` | `47.02` | `0.9967` | `8` | **True** (`BER 0.0`) | **True** (`BER 0.0`) |
| **`1.00`** | `44.64` | `0.9943` | `10` | **True** (`BER 0.0`) | **True** (`BER 0.0`) |
| `1.25` | `42.76` | `0.9913` | `13` | **True** (`BER 0.0`) | **True** (`BER 0.0`) |
| `1.50` | `41.21` | `0.9877` | `16` | **True** (`BER 0.0`) | **True** (`BER 0.0`) |

## 3. WAVES-Informed 54-Condition Robustness Results (`16` Families)

- **TrustMark Q ONNX (`strength=1.0`, margin gate `5.794`):** Exact locator recovered in **`47 / 54`** conditions (`87.0%`):
  - **Survived cleanly (`BER = 0.0`):** JPEG down to `Q=35`, WebP down to `Q=60`, PNG/JPEG metadata stripping, scaling `0.35x..0.85x`, center crops `>=75%`, corner crops `>=80%`, `+2°` rotation, brightness/contrast/color/grayscale transformations, Gaussian blur up to `sigma=2.2`, Gaussian noise up to `sigma=10`, local opaque patches up to `96x96`, all 3 screenshot composite chains, and all 5 multi-step sequential pipelines (`C50..C54`).
  - **Failed (`7 / 54` conditions):** Severe crops (`C19` Center 60%, `C22` Corner 70%), unsearched rotations >=5° (`C24` +5°, `C25` +15°, `C26` 90°), and heavy noise (`C42` `sigma=18`, `C43` `sigma=28`).
- **Classical DCT-QIM (`delta=28.0`):** Exact locator recovered in **`19 / 54`** conditions (`35.2%`), failing on JPEG <=70, scaling, all crops, all rotations, Gaussian blur >=1.0, noise >=10, and multi-step chains.
- **White-Box Residual Transplantation Security Verification (`TH-WM-07`):** Subtracting `tm_stego - cover` and injecting it onto an unrelated image (`seed=9999`) caused the watermark decoder to recover the victim locator (`detected: true`), while CRYPTOLENS's cryptographic spatial Merkle commitment immediately detected **`16 / 16` mismatched tiles** (`SPATIAL_VIOLATION_LOCALIZED`), confirming `INV-WM-01`.

## 4. Latency Scaling & Memory Consumption (Ryzen 5 5600H CPU)

| Dimensions | Gate `5.794` Pass | BCH-Only Pass | Median Logit Margin | Encode Med / P95 (ms) | Decode Med / P95 (ms) |
|---|---|---|---|---|---|
| `128x128` | `5/5` | `5/5` | `8.028` | `104.58 / 121.48` | `39.36 / 44.01` |
| `256x256` | `5/5` | `5/5` | `11.158` | `108.06 / 112.74` | `38.02 / 42.02` |
| `512x512` | `5/5` | `5/5` | `11.762` | `126.06 / 217.84` | `37.65 / 40.83` |
| `1024x1024` | `5/5` | `5/5` | `6.499` | `187.05 / 198.43` | `32.31 / 43.35` |

- **Peak Process Working Set (`Win32 GetProcessMemoryInfo`):** **`651.64 MiB`** across full ONNX session loads, 54x2 decodes, plots, and spatial hashing (well within 8 GB host ceiling).
- **Resolution Margin Caveat:** On `1024x1024`, bilinear upsampling/downsampling attenuates median logit margin to **`6.499`** (and dipped slightly around `5.8` on an initial seed test), showing that fixed `256x256`-calibrated logit thresholds should be resolution-stratified in future benchmarks.

## 5. Reproducible Artifacts & Plots

- Raw CSV: [robustness_results.csv](../../experiments/watermark-robustness/robustness_results.csv) | JSON Summary: [benchmark_summary.json](../../experiments/watermark-robustness/benchmark_summary.json)
- Plots: [family_recovery_comparison.png](../../experiments/watermark-robustness/plots/family_recovery_comparison.png), [strength_quality_robustness_tradeoff.png](../../experiments/watermark-robustness/plots/strength_quality_robustness_tradeoff.png), [jpeg_severity_vs_ber.png](../../experiments/watermark-robustness/plots/jpeg_severity_vs_ber.png), [latency_vs_dimensions.png](../../experiments/watermark-robustness/plots/latency_vs_dimensions.png), [threshold_recovery_sweep.png](../../experiments/watermark-robustness/plots/threshold_recovery_sweep.png)
