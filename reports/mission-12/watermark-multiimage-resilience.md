# CRYPTOLENS — Multi-Image Watermark Statistical Resilience & Negative-Control Audit (`M12-T15`)

- **Skills Applied:** `cryptolens-watermarking`, `cryptolens-adversarial-testing`, `statistical-analysis`
- **Results Artifact:** [`experiments/mission-12/e4_watermark_resilience_results.json`](../../experiments/mission-12/e4_watermark_resilience_results.json)
- **Evaluated Codec & Lock:** `OfflineTrustMarkOnnxBackend` (`trustmark-Q-encoder` + `decoder_Q.onnx`, SHA-256 verified), BCH(100,61,5) locator payload (`c12000000000`..`c1200000001d`), frozen threshold `5.794`.

## 1. Multi-Image Empirical Results ($N = 30$ Source-Disjoint CC0 Embedded + $N = 30$ Negative Controls)

| Evaluation Condition | $N$ | Detection / Recovery Rate | Cluster-Boot 95% CI | Clopper–Pearson 95% CI | Mean Margin (Threshold `5.794`) | Mean BER |
|---|---:|---:|---|---|---:|---:|
| **Unwatermarked Negative Controls** | `30` | `0 / 30` FP (**`0.0000` FPR**) | — | `[0.0000, 0.1157]` | `0.2998` | — |
| **`clean` (direct output)** | `30` | **`1.0000`** (`30 / 30`) | `[1.0000, 1.0000]` | `[0.8843, 1.0000]` | `10.4179` | `0.00000` |
| **`jpeg_q75`** | `30` | **`0.9333`** (`28 / 30`) | `[0.8333, 1.0000]` | `[0.7793, 0.9918]` | `9.3512` | `0.00000` *(on hits)* |
| **`jpeg_q50`** | `30` | **`0.8333`** (`25 / 30`) | `[0.7000, 0.9667]` | `[0.6528, 0.9436]` | `8.1359` | `0.00000` *(on hits)* |
| **`resize_75pct`** | `30` | **`1.0000`** (`30 / 30`) | `[1.0000, 1.0000]` | `[0.8843, 1.0000]` | `10.4192` | `0.00000` |
| **`resize_1024px`** *(up to `<=768` base)* | `30` | **`1.0000`** (`30 / 30`) | `[1.0000, 1.0000]` | `[0.8843, 1.0000]` | `10.3886` | `0.00000` |
| **`crop_center_50pct`** *(50% spatial crop)* | `30` | **`0.0000`** (`0 / 30`) | `[0.0000, 0.0000]` | `[0.0000, 0.1157]` | `0.4005` | `0.39344` |
| **`gaussian_blur_1.5`** | `30` | **`1.0000`** (`30 / 30`) | `[1.0000, 1.0000]` | `[0.8843, 1.0000]` | `10.4561` | `0.00000` |

## 2. Perceptual Quality & Timing (`N = 30`)
- **Imperceptibility:** Mean PSNR **`43.633 dB`** (minimum `38.729 dB` across all 30 scenes), mean luminance SSIM proxy `0.99956`.
- **Latency (`CPUExecutionProvider`):** Encode median `153.95 ms`, decode median `29.97 ms`.
- **Key Limitation Quantified (`Rule 13`):** While `clean`, `resize_75pct`, `resize_1024px`, and `gaussian_blur_1.5` hit `30/30` (`100%`) recovery and `jpeg_q75`/`jpeg_q50` hold `93.3%`/`83.3%`, **center `50%` spatial cropping breaks TrustMark Q cleanly across `30/30` (`0%`) natural photographs** (`margin = 0.4005 < 5.794`, BER `0.3934`) — corroborating M10's single-image warning at statistical scale.
