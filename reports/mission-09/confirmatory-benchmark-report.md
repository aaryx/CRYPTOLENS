# Mission 09 Confirmatory Empirical Benchmark Report (`M09-T22`, `M09-T23`, `M09-T25`)

**Preregistration:** [`research/methodology/preregistered-video-protocol.json`](../../research/methodology/preregistered-video-protocol.json) (`sha256:14c20ca299501f38118f12696dacb6f1fd20eb660510491dc6d1dbc5b3844e7e`)  
**Sealed Confirmatory Lock:** [`experiments/mission-09/results/sealed_confirmatory_video_predictions_v1.lock.json`](../../experiments/mission-09/results/sealed_confirmatory_video_predictions_v1.lock.json) (`sha256:df585d826fa1b62b040b0600f4b5c779d0d3043d663c9c4cd0442cc41daf8a54`)  
**Unit of Analysis:** $N = 16$ source-disjoint natural/scientific `skimage.data` clusters × `12` variants = **`192` confirmatory short videos** (`dev` `48`-clip split remained strictly separate).

---

## 1. RQ1 — Cryptographic & Semantic Safety (Cluster-Mean MVR, Holm $m=4$)
| Comparator (`B = 12` Frames / `36`-Frame Clips) | Cluster-Mean MVR $\downarrow$ | 95% Interval | Holm-Adjusted $p$ vs `CHRONOS` |
|---|---:|---:|---|
| **`CRYPTOLENS CHRONOS`** (`scene_aware`) | **`0.00000`** | `[0.00000, 0.00000]` | Reference |
| `Baseline: Missing = Fake` | `0.41667` | `[0.41667, 0.41667]` | **$p = 0.000252$** (`raw=0.000063`) |
| `Baseline: C2PA Blind Trust` | `0.08333` | `[0.08333, 0.08333]` | **$p = 0.000252$** (`raw=0.000063`) |

`CHRONOS` achieved `0` major semantic violations across all `192` confirmatory evaluations, detecting `16/16` (`1.0000`) valid-C2PA + spliced-footage conflicts (`VCF-01`) and `16/16` broken BMFF bindings (`INVALID_PROVENANCE_BMFF_MISMATCH`).

## 2. RQ2 — Bounded Sampling Localization (`B = 12`, $N = 16$ Clusters)
| Sampling Strategy | Temporal IoU (Temporal Attacks) $\uparrow$ | 95% Interval | Attack Recall $\uparrow$ | Holm-Adjusted $p$ vs `scene_aware` |
|---|---:|---:|---:|---|
| **`scene_aware` (`B=12`)** | **`0.36652`** | `[0.30597, 0.42707]` | **`0.84821`** `[0.7832, 0.9132]` | Reference |
| `uniform` (`B=12`) | `0.27092` | `[0.23727, 0.30456]` | `0.74107` `[0.6381, 0.8440]` | **$p = 0.012728$** (`raw=0.006364`) |
| `keyframe` (`B=12`) | `0.27010` | `[0.23823, 0.30197]` | — | **$p = 0.015069$** (`raw=0.015069`) |

## 3. RQ3 — Honest Confounder Sensitivity & Variant Breakdown (`scene_aware`, $N=16$ each)
| Variant | Anomaly / Review Flag Rate | Abstention Rate | Major Violation Rate | Mean tIoU | `VCF-01` Rate | `VCF-02` Rate |
|---|---:|---:|---:|---:|---:|---:|
| `clean_unsigned` | `0.3125` | `0.6875` | `0.0` | `—` | `0.0` | `0.0` |
| `clean_signed_c2pa` | `0.3125` | `0.0` | `0.0` | `—` | `0.3125` | `0.0` |
| `benign_crf28_recompress` | `0.3750` | `0.6250` | `0.0` | `—` | `0.0` | `0.0` |
| `benign_exposure_fade` | `0.4375` | `0.5625` | `0.0` | `—` | `0.0` | `0.0` |
| `benign_static_hold` | **`0.9375`** | `0.0625` | `0.0` | `—` | `0.0` | `0.0` |
| `attack_segment_splice` | **`1.0000`** | `0.0` | `0.0` | **`0.6816`** | `0.0` | `0.0` |
| `attack_frame_insertion_flash` | **`1.0000`** | `0.0` | `0.0` | `0.4349` | `0.0` | `0.0` |
| `attack_frame_spatial_splice` | `0.6875` | `0.3125` | `0.0` | `0.4242` | `0.0` | `0.0` |
| `attack_temporal_reorder` | `0.6875` | `0.3125` | `0.0` | `0.1750` | `0.0` | `0.0` |
| `attack_frame_duplication` | `0.5625` | `0.4375` | `0.0` | `0.1745` | `0.0` | `0.0` |
| `attack_c2pa_signed_broken_mdat` | **`1.0000`** | `0.0` | `0.0` | `0.1615` | `0.0` | `0.6875` |
| `attack_c2pa_signed_plus_splice` | **`1.0000`** | `0.0` | `0.0` | **`0.7505`** | **`1.0000`** | `0.0` |

### Key Honest Disclosures (`Rule 13`)
- **`calibrated_video_score` remained `null` in all `576/576` runs.**
- **Benign static-hold confusion (`0.9375`) and moderate fade/CRF28 review rates (`0.375–0.4375`, `0.3125` clean `VCF-01`)** are preserved verbatim without post-hoc confirmatory tuning, demonstrating why passive statistical video detectors remain strictly non-cryptographic advisory review signals paired with explicit `benign_alternatives`.

| RQ1 Major Violation Rate | RQ2 Sampling Temporal IoU | RQ3 Confounder vs Attack Rates |
|---|---|---|
| ![RQ1 MVR](../../experiments/mission-09/plots/rq1_major_violation_comparison.png) | ![RQ2 tIoU](../../experiments/mission-09/plots/rq2_sampling_tiou_and_recall.png) | ![RQ3 Rates](../../experiments/mission-09/plots/rq3_confounder_vs_attack_rates.png) |
