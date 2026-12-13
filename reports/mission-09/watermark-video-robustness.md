# Per-Frame TrustMark Q Video Compression Survival Report (`M09-T17`, `M09-T26`)

**Artifact:** [`experiments/mission-09/results/resource_benchmark_summary.json`](../../experiments/mission-09/results/resource_benchmark_summary.json) (`trustmark_h264_crf_survival`)  
**Scope:** Proactive creator-embedded Adobe TrustMark Variant Q ONNX (`models/model-lock.json` verified) probed per frame across FFmpeg `libx264` (`yuv420p`) transcodes of increasing severity (`CRF 18, 23, 28, 35`).

## 1. Observed H.264 Compression Robustness
| FFmpeg `libx264` CRF | Frames Probed | Exact Locator Match (`deadbeefcafe`) | Mean BCH Bit Error Rate (`BER`) | Mean Decoder Logit Margin |
|---|---:|---:|---:|---:|
| `CRF 18` *(near-lossless)* | `3` | **`3 / 3`** | **`0.00000`** | `8.3721` |
| `CRF 23` *(standard default)* | `3` | **`3 / 3`** | **`0.00000`** | `8.3666` |
| `CRF 28` *(heavy web squeeze)* | `3` | **`3 / 3`** | **`0.00000`** | `8.0868` |
| `CRF 35` *(aggressive degradation)* | `3` | **`3 / 3`** | **`0.00000`** | `6.9468` |

## 2. Security & Epistemic Interpretation
- Per-frame TrustMark Q survives H.264 macroblock quantization cleanly at `256×256` (`CRF 18` through `CRF 35`), unlike uncompressed frame SHA-256 commitments (`cryptolens.temporal.merkle.v1`).
- **Temporal Transplantation Warning (`Rule 9` / `VCF-04`):** Per-frame image watermarks remain vulnerable to frame-swapping or splicing watermarked frames from a distinct clip; CRYPTOLENS surfaces multi-locator conflicts (`VCF-04_CONFLICTING_FRAME_WATERMARKS`) and keeps watermark matches strictly separate from signed BMFF hard integrity.

![RQ4 TrustMark CRF Survival](../../experiments/mission-09/plots/rq4_trustmark_crf_survival.png)
