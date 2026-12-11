# CRYPTOLENS Mission 05: Passive Forensics Benchmark Report

**Results File:** [benchmark_results.json](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/benchmark_results.json)  
**Corpus Manifest:** [manifest.json](file:///d:/Project/CRYPTOLENS/datasets/forensics/manifest.json)  
**Scope:** One-shot evaluation on disjoint `pilot_eval` split (`n = 48` non-synthetic assets across `6` source clusters + `n = 2` `fully_synthetic` separated controls; `SAFIRE` evaluated on deterministic `14`-image non-synthetic stratified subset + `2` `fully_synthetic` due to `18.94s`/image CPU transformer latency).

---

## 1. Image-Level Manipulation Screening (`pilot_eval`, Frozen Thresholds)

| Detector | `n` (Clusters) | Image `AUROC` (95% Cluster CI) | `AUPRC` | `Bal Acc` (95% CI) | `F1` (95% CI) | Overall `FPR` | Benign-Edit `FPR` | `TP / TN / FP / FN` |
|---|---|---|---|---|---|---|---|---|
| `trufor_research` | 48 (6) | `0.7500` (`[0.646, 0.876]`) | `0.8482` | `0.7000` (`[0.578, 0.817]`) | `0.6800` (`[0.476, 0.833]`) | `0.1667` | `0.2500` | `17 / 15 / 3 / 13` |
| `classical_noise` | 48 (6) | `0.7648` (`[0.680, 0.887]`) | `0.8448` | `0.6611` (`[0.556, 0.778]`) | `0.6792` (`[0.524, 0.800]`) | `0.2778` | `0.3333` | `18 / 13 / 5 / 12` |
| `classical_frequency` | 48 (6) | `0.7648` (`[0.441, 0.961]`) | `0.8236` | `0.7000` (`[0.533, 0.867]`) | `0.6800` (`[0.350, 0.881]`) | `0.1667` | `0.1667` | `17 / 15 / 3 / 13` |
| `classical_jpeg_block` | 48 (6) | `0.7407` (`[0.639, 0.904]`) | `0.8200` | `0.6833` (`[0.556, 0.789]`) | **`0.8000`** (`[0.759, 0.849]`) | `0.5000` | `0.4167` | `26 / 9 / 9 / 4` |
| `classical_ela` | 48 (6) | `0.7241` (`[0.715, 0.774]`) | `0.8320` | `0.6333` (`[0.578, 0.689]`) | `0.6667` (`[0.522, 0.774]`) | `0.3333` | `0.1667` | `18 / 12 / 6 / 12` |
| `safire_permissive` (stratified) | 14 (2) | `0.5833` (`[0.556, 0.600]`) | `0.6614` | `0.6458` (`[0.646, 0.700]`) | `0.6667` (`[0.571, 0.750]`) | `0.3333` | `0.2500` | `5 / 4 / 2 / 3` |
| `classical_copymove_orb` | 48 (6) | `0.5083` (`[0.383, 0.567]`) | `0.6101` | `0.5167` (`[0.467, 0.567]`) | `0.3077` (`[0.065, 0.528]`) | `0.1667` | `0.1667` | `6 / 15 / 3 / 24` |

*(Confidence intervals via 2,000 source-cluster bootstrap resamples so multi-transform derivatives of one source are never treated as independent replicates.)*

---

## 2. Pixel-Level Localization Quality (`pilot_eval` Manipulated Images & Authentic Controls)

| Detector | Manipulated `n` | Mean Pixel `IoU` (@ frozen `tau_px`) | Pooled Pixel `F1` | Pixel `AUPRC` | Authentic Pixel False-Alarm Area |
|---|---|---|---|---|---|
| `trufor_research` | 30 | **`0.6877`** | **`0.8004`** | `0.8582` | `0.05434` (5.4%) |
| `safire_permissive` | 8 | `0.3244` | `0.6034` | **`0.8903`** | `0.05605` (5.6%) |
| `classical_frequency` | 30 | `0.2430` | `0.3532` | `0.3684` | `0.01713` (1.7%) |
| `classical_noise` | 30 | `0.2973` | `0.3188` | `0.2319` | `0.02189` (2.2%) |
| `classical_jpeg_block` | 30 | `0.1742` | `0.3141` | `0.2535` | `0.02838` (2.8%) |
| `classical_ela` | 30 | `0.0882` | `0.1209` | `0.0881` | `0.00884` (0.9%) |
| `classical_copymove_orb` | 30 | `0.0131` | `0.0300` | `0.0503` | `0.00509` (0.5%) |

---

## 3. Separate Whole-Image Synthetic Control (`fully_synthetic`, `n = 2` in `pilot_eval`)

Per `M05-T04`, wholly procedurally generated images carry `mask_file = null` and are never scored for pixel tampering IoU:
- `trufor_research`: `flagged_rate = 0.0000`, `mean_calibrated_score = 0.6260` (note: local manipulation localizers detect spatial *inconsistency*, not globally uniform synthesis!)
- `safire_permissive`: `flagged_rate = 1.0000`, `mean_calibrated_score = 0.5554`
- `classical_ela`: `flagged_rate = 1.0000`, `mean_calibrated_score = 0.7117`
- `classical_frequency`: `flagged_rate = 0.0000`, `mean_calibrated_score = 0.2755`

---

## 4. Visual Artifacts Generated

- [detector_image_comparison.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/detector_image_comparison.png)
- [risk_coverage_curves.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/risk_coverage_curves.png)
- [qual_fsrc_06_chelsea_authentic.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/qual_fsrc_06_chelsea_authentic.png)
- [qual_fsrc_06_chelsea_benign_jpeg82.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/qual_fsrc_06_chelsea_benign_jpeg82.png)
- [qual_fsrc_06_chelsea_copymove.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/qual_fsrc_06_chelsea_copymove.png)
- [qual_fsrc_06_chelsea_splice_q60.png](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/figures/qual_fsrc_06_chelsea_splice_q60.png)

---

## 5. Key Scientific Findings (Supporting CRYPTOLENS Thesis & Rule 8)

1. **Pixel Localization Gap**: Learned models cleanly outperform classical statistical analyzers on spatial tampering segmentation (`TruFor` `Pixel F1 = 0.8004`, `IoU = 0.6877`; permissive `SAFIRE` `Pixel AUPRC = 0.8903`, `Pixel F1 = 0.6034`, despite zero fine-tuning vs `0.0300..0.3532` across classical baselines).
2. **Benign-Edit False Positive Persistence**: Every evaluated passive detector suffered `16.7%..41.7%` false positives on benign edits (`JPEG Q82`, crop + brightness). Passive models MUST NOT serve as standalone arbiters of authenticity (`Rule 8`), validating CRYPTOLENS's cryptographic-first + typed paraconsistent architecture.
3. **Whole-Synthetic Blind Spot**: `TruFor` flagged `0/2` `fully_synthetic` images at `tau_img = 0.76` because uniform noise/generation lacks an unedited vs spliced boundary, proving why passive localization ≠ AI-generated image detection (`M05-T02`).
