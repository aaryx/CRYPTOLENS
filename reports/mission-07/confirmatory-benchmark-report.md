# CRYPTOLENS — Confirmatory Localization & Benchmark Report (`M07-T13`)

**Neural Localization Results:** [`experiments/mission-07/results/neural_localization_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/neural_localization_results.json)  
**Stratum Visualization:** [`experiments/mission-07/plots/fig5_passive_stratum_localization.png`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/plots/fig5_passive_stratum_localization.png)

> [!NOTE]
> **License & Scope Separation:** `TruFor` (`GRIP-UNINA`) is **Research-Only (`allow_research_models=True`)** and excluded from Apache-2.0 distribution; `SAFIRE` carries permissive `CC-BY-4.0` weights (`allow_research_models=False`). Both neural localizers were run on stratified hardware-bounded CPU sub-cohorts (`N = 40` natural + `N = 20` procedural for TruFor; `N = 8` natural for SAFIRE) and remain secondary exploratory localization evaluations relative to the `N = 170`-cluster confirmatory decision cohort.

---

## 1. Stratified Pixel & Image Localization Comparison (Matched Evaluation Subsets)

| Detector / Mechanism | License Tier | Natural Stratum (`N`) | Image AUROC (Raw / Cal) | Macro Tampered Pixel F1 | Pixel IoU | Empty-Mask Retention (Clean) | Clean Pixel FPR | Mean CPU Latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`TruFor ONNX`** *(Research-Only)* | Nonprofit Research | `N = 40` (`20` pairs) | **`0.9175`** / `0.9175` | **`0.7979`** | **`0.7573`** | — *(thresh `0.50`)* | `0.0315` | `3,976.3 ms` |
| **`SAFIRE ONNX`** *(OSS Optional)* | `CC-BY-4.0` | `N = 8` (`4` pairs) | — *(subset)* | `0.6470` | — | — | `0.1642` | `22,092.3 ms` |
| **`NoiseResidual` Classical** | Apache-2.0 / MIT | `N = 40` (matched) | Heuristic only | `0.1002` | `0.0717` | `0.1500` | `0.0220` | `< 30 ms` |
| **`ELA` Classical** | Apache-2.0 / MIT | `N = 40` (matched) | Heuristic only | `0.0000` | `0.0000` | `1.0000` | `0.0000` | `< 30 ms` |
| **`Spatial Merkle` (`32x32` tiles)** | Apache-2.0 / MIT | `n = 24` supplied | **Cryptographic** (`100%` image flag) | `0.1088` *(JPEG re-encoded)* | `0.0575` | **`1.0000`** | `0.5686` *(global JPEG diff)* | `11.1 ms` |

### Why Spatial Merkle & Learned Passive Forensics Play Distinct, Complementary Roles
1. **Exact Lossless vs. Recompressed Localization:** When tampered assets are saved through **lossy JPEG re-encoding (`Q=90/92`)**, every `8x8` DCT quantization cell changes at byte level relative to `S0_signed.jpg`. Consequently, exact `32x32` Spatial Merkle flags every changed tile cleanly (`100%` tamper detection, `100%` empty-mask retention on matched unedited PNG/JPEG refs), resulting in `0.1088` Semantic Pixel F1 (`56.9%` global background byte-diff tiles), **whereas `TruFor` localizes the actual spliced semantic patch across JPEG re-encoding at `0.7979` Pixel F1 and `3.15%` clean pixel FPR**. Conversely, on lossless PNG localized edits (`M03`), Spatial Merkle localizes the edited tile boundary with deterministic `1.000` precision where passive heuristics miss clean copy-moves (`0.1002` F1).

---

## 2. Independent Natural vs. Procedural ISP Domain-Shift Replication (`TruFor`) & External Check

- **Natural CC0 Stratum (`N = 40`):** Authentic raw mean = `0.2116`, tampered raw mean = `0.7764`, **Authentic FPR at frozen `0.61` threshold = `0.0000` (`0/20`)**, raw ECE = `0.0777` (Brier `0.1039`), frozen `M06 logit_temperature` ECE = **`0.1247`** (Brier `0.1186` — softening occurred because `frozen_calibration_m06_v2` was calibrated over mixed M05 imagery including procedural ISP captures).
- **Procedural ISP Stratum (`N = 20`, 10 disjoint clusters):** Authentic raw mean spiked to **`0.8132`** (`tampered = 0.9394`), yielding **`0.8000` (`80%`) Authentic FPR at `0.61`**, Image AUROC `0.5800` (raw) / `0.6100` (cal), raw ECE = `0.4325` (`0.3972` cal). **Replicates `RR-M06-02` out-of-distribution collapse on procedural synthetic imagery cleanly.**
- **External `grip-unina/TruFor` Sample Sanity Check (`4` images):** `pristine1.jpg` (`0.1706` raw), `pristine2.jpg` cropped `512px` (`0.0614`), `tampered2.png` (`0.9979`), and **`tampered1.png` (`2048x1536` bounded center `512px` crop: `0.1816`)** — revealing concretely how bounding RAM via center-cropping `> 1500px` assets on low-memory CPUs can clip away a peripheral forgery (`cryptolens-tamper-localization` step 2 constraint).
