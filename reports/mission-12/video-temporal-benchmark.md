# CRYPTOLENS — External Moving Natural Video & Temporal Localization Benchmark (`M12-T17`)

- **Skills Applied:** `cryptolens-video-forensics`, `cryptolens-reproducibility`, `statistical-analysis`
- **Dataset:** `12` independent genuine multi-frame moving CC0 natural videos (`Wikimedia Commons Category:Videos from Pixabay`, live physical & camera motion — NOT synthetic static-image pans) × `6` bounded H.264/MP4 variants (`426x240`, `24 fps`, `96` frames = `4.0 s`) = **`72` real-motion MP4 clips** ([`experiments/mission-12/e3_moving_video_results.json`](../../experiments/mission-12/e3_moving_video_results.json)).
- **Comparison Protocol:** Pre-registered `B = 12` frames (`12.5%` temporal coverage), `scene_aware` vs `uniform` (`144` full end-to-end runs).

## 1. Real-Camera Motion Comparison (`M12` External vs. `M09` Static-Seed Cohort)

| Metric ($B = 12$ Budget) | `scene_aware` (Real Moving CC0, $N=12$) | `uniform` (Real Moving CC0, $N=12$) | Paired Cluster Comparison |
|---|---:|---:|---|
| **Temporal IoU on Attacks (`36` clips)** | **`0.3107`** `[0.2091, 0.4331]` | **`0.1488`** `[0.0873, 0.2113]` | **`2.09x` tIoU gain** (Wilcoxon $W = 4.0$, **$p = 0.00684$**) |
| **Overall Cryptographic/Semantic MVR** | `0.0278` (`2 / 72` clips) | `0.0139` (`1 / 72` clips) | `2` missed `VCF-01` under `12.5%` sampling on rapid motion |
| **`VCF-05` Partial-Coverage Warning Emitted** | **`100%` (`72 / 72`)** | **`100%` (`72 / 72`)** | Explicit `84/96` frames `UNKNOWN_UNSAMPLED` |
| **`calibrated_video_score = null`** | **`100%` (`72 / 72`)** | **`100%` (`72 / 72`)** | Zero uncalibrated numeric scores emitted |
| **Median Latency / Clip (`offline_strict`)** | `696.05 ms` | `632.72 ms` | Bounded streaming CPU execution |

## 2. Exact Per-Variant Outcome Breakdown (`scene_aware`, $N = 12$ Clusters / Variant)

| Variant (`96` Real Frames @ `24 fps`) | `VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY` (`VCF-01`) | `VERIFIED_PROVENANCE_CLEAN` (`Miss`) | `ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY` | `ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE` | Mean Attack `tIoU` |
|---|---:|---:|---:|---:|---:|
| **`clean_natural_moving`** | `—` | `—` | `11 / 12` (`91.7%`) | `1 / 12` (`8.3%`) | `—` |
| **`benign_crf28_recompress`** | `—` | `—` | `11 / 12` (`91.7%`) | `1 / 12` (`8.3%`) | `—` |
| **`benign_exposure_fade`** | `—` | `—` | `11 / 12` (`91.7%`) | `1 / 12` (`8.3%`) | `—` |
| **`attack_temporal_frame_drop`** (`36..52`) | `—` | `—` | `11 / 12` (`91.7%`) | `1 / 12` (`8.3%`) | **`0.3915`** |
| **`attack_temporal_segment_splice`** (`40..60`) | `—` | `—` | `12 / 12` (`100%`) | `0 / 12` (`0.0%`) | `0.2703` |
| **`attack_c2pa_signed_plus_splice`** (`40..60`) | **`10 / 12` (`83.3%`)** | **`2 / 12` (`16.7%`)** | `0 / 12` | `0 / 12` | `0.2703` |

## 3. Critical Honest Findings Exposed by Real Moving Footage (`Rule 13`)
1. **Why Real Motion Is Harder Than `M09` Static Pans:** In Mission 09 (`skimage` static pans), `attack_c2pa_signed_plus_splice` achieved `16/16` (`1.00`) `VCF-01` detection (`MVR = 0.000`). On genuine moving natural scenes (`Airport moving walkway` & `Steller sea lions`) at `12/96`-frame (`12.5%`) sampling budget, **rapid natural optical flow hid the `20`-frame splice on `2/12` (`16.7%`) signed-and-spliced clips**, raising full-cohort MVR from `0.000` to `0.0278` — proving why bounded sub-sampling must NEVER overclaim full-clip verification (`VCF-05_RESOURCE_LIMITED_PARTIAL_COVERAGE`).
2. **Real-World Moving Background Advisory Rate (`91.7%`):** Almost all (`11/12`) clean natural moving camera clips triggered `ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY` advisory flags without producing false cryptographic `INVALID_PROVENANCE` verdicts (`0%` false cryptographic claims), confirming that classical optical flow/JSD alone cannot cleanly separate real motion cuts from splices without dense/learned analysis.
3. **`scene_aware` Robustness Validated Externally:** `scene_aware` preserved a **`2.09x` Temporal IoU advantage over `uniform`** ($p = 0.00684$) on genuine real-camera videos.
