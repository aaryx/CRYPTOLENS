# M12-T16: External Image Tamper Localization Benchmark (`CocoGlide`)

- **Task ID**: `M12-T16`
- **Status**: `COMPLETED` (`[VERIFIED]`)
- **Primary Skills**: `cryptolens-tamper-localization`, `cryptolens-image-forensics`, `statistical-analysis`, `cryptolens-dataset-governance`
- **Artifact**: [e2_cocoglide_results.json](file:///d:/Project/CRYPTOLENS/experiments/mission-12/e2_cocoglide_results.json) (copied cleanly to `research/evaluation/e2_cocoglide_results.json`)
- **Dataset Scope**: External diffusion-inpainting benchmark `nebula/CocoGlide` (`split=glide`, MS-COCO `val2017` source-disjoint pairs, zero prior SHA/dHash/COCO-ID overlap against Mission 07 corpora per [dataset-governance-report.md](file:///d:/Project/CRYPTOLENS/reports/mission-12/dataset-governance-report.md)).

## 1. Benchmark Design & Licensing Boundaries

Following pre-registered protocol Track `E2` (`research/methodology/mission-12-external-protocol.json`), all `120` held-out pairs (`60` tampered GLIDE diffusion-inpainted + `60` real COCO-val2017 controls) were evaluated locally offline across:

1. `classical_ela_noise_v1` (built-in Apache-2.0 CPU baseline).
2. `TruFor` (`trufor-research-v1`, Research-Only non-commercial weight isolated outside OSS bundles), evaluated both raw (`trufor_raw_all_120`) and under Mission 06 frozen calibration (`frozen_calibration_m06_v2`, `inv_temp=0.5`, `b=-0.05`, `threshold=0.61`, `trufor_cal_all_120`).
3. `SAFIRE` (`safire-encoder-v1` + `safire-decoder-v1`, permissive CC-BY-4.0 weight), evaluated on the pre-registered CPU-bounded paired `N=30` subset (`15` tampered + `15` clean) alongside matched `TruFor` comparison (`trufor_on_safire_subset_30`).

## 2. Quantitative Results

| Detector / Slice | `n` (Fake / Real) | Image AUROC | ECE | Brier | Macro Tampered Pixel F1 (95% Boot CI) | Macro Pixel IoU | Clean Image FPR (`>=0.61`) | Clean Pixel FPR (`>=0.50`) | Median Latency (ms) | License Scope |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `classical_ela_noise_v1` (`all_120`) | 120 (60 / 60) | `0.5144` | `0.2901` | `0.3373` | `0.0014` (`[0.0004, 0.0030]`) | `0.0007` | **`0.0000`** | `0.0013` | **`18.51`** | Apache-2.0 (OSS Core) |
| `TruFor` Raw (`all_120`) | 120 (60 / 60) | **`0.7953`** | `0.1353` | `0.2078` | `0.2844` (`[0.2087, 0.3676]`) | `0.2209` | `0.0833` | `0.0165` | `1195.87` | Research-Only (Isolated) |
| `TruFor` Calibrated (`all_120`) | 120 (60 / 60) | **`0.7953`** | **`0.1229`** | **`0.2025`** | `0.2844` (`[0.2087, 0.3676]`) | `0.2209` | `0.0667` | `0.0165` | `1195.87` | Research-Only (Isolated) |
| `SAFIRE` Raw (`subset_30`) | 30 (15 / 15) | `0.5156` | `0.2185` | `0.3030` | **`0.3609`** (`[0.2487, 0.4756]`) | `0.2451` | `0.6667` | `0.2649` | `18506.47` | CC-BY-4.0 (Permissive) |
| `TruFor` Matched (`subset_30`) | 30 (15 / 15) | `0.7289` | `0.1457` | `0.2146` | `0.3279` (`[0.1668, 0.5016]`) | **`0.2581`** | `0.1333` | `0.0198` | `1182.56` | Research-Only (Isolated) |

*(Note: inside `e2_cocoglide_results.json`, the quick inline `memory_win32` probe captured `win32_error`; authoritative OS memory measurements via `K32GetProcessMemoryInfo` are reported separately in `M12-T23` / `m12_e2e_perf_and_privacy.json`.)*

## 3. Honest Scientific Interpretation & Negative Findings

1. **Classical Heuristic Failure on Diffusion Inpainting**: `classical_ela_noise_v1` achieves `0.0000` clean false positives at `18.51 ms` median runtime, but near-chance image discrimination (`AUROC = 0.5144`) and near-zero pixel overlap (`Pixel F1 = 0.0014`) on GLIDE edits because latent diffusion inpainting does not preserve double-JPEG quantization grids assumed by classical ELA/noise residuals.
2. **TruFor Transfer & Calibration Value**: Without retraining or peeking at `CocoGlide` thresholds, `TruFor` transfers to diffusion inpainting at `AUROC = 0.7953` (`Pixel F1 = 0.2844`), and frozen temperature scaling improves calibration (`ECE` `0.1353 -> 0.1229`, `Brier` `0.2078 -> 0.2025`, `CleanImgFPR` `0.0833 -> 0.0667`), yet still emits `4/60` (`6.67%`) clean false positives—confirming passive neural maps remain statistical evidence, not cryptographic proof.
3. **SAFIRE Precision–Recall–Latency Trade-Off (Critical Negative Result)**: Under its default uncalibrated foreground probability heuristic, permissive `SAFIRE` recovers higher raw tampered Pixel F1 (`0.3609` vs. `0.3279` for matched `TruFor`) but suffers severe false-positive inflation on clean COCO photos (`CleanImgFPR = 0.6667`, `CleanPixFPR = 0.2649`, `AUROC = 0.5156`) and requires `18.51 s/image` on CPU—precluding untuned standalone deployment in CRYPTOLENS's permissive `FAST`/`BALANCED` OSS default tier.
4. **Epistemic Takeaway**: Passive tamper localization provides valuable post-stripping spatial localization clues when cryptographic sidecars are absent, yet even SOTA models require strict non-authoritative evidence typing and domain-shift safeguards (`Rule 8`, `Rule 13`).
