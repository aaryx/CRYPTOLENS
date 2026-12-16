# CRYPTOLENS — Mission 12 Dataset & Split Governance Report (`M12-T08`)

- **Skills Applied:** `cryptolens-dataset-governance`, `exploratory-data-analysis`, `cryptolens-research-integrity`
- **Core Boundary:** Raw media assets (`data/raw/`) are strictly gitignored (`*.jpg`, `*.png`, `*.mp4`, `*.webm`); only hashed JSON manifests, licenses, and reproducible scripts are committed.

## 1. Cross-Mission Corpus Inventory, Licenses & Isolation Audit

| Corpus / Split ID | Source Origin | Verified License | Size | Overlap / Leakage Check | Redistribution Status |
|---|---|---|---:|---|---|
| **M05/M06 Pilot & Calibration** | `datasets/forensics/` (`fsrc_00..11`, `src_00..05`) | MIT / BSD-0 / PublicDomain | 148 images | Training-fit split (`frozen_calibration_m06_v2`) — **strictly excluded** from M07/M12 | Derived code only |
| **M07 Natural Primary Cohort** | Wikimedia Commons CC0 + `skimage` disjoint subset | `CC0` / `BSD-0` | 170 clusters (`1,020` items) | `0` SHA-256 & `min pHash Hamming > 8` vs M05/M06 | Kept offline in `data/raw/` |
| **M07 Procedural ISP Control** | Deterministic NumPy ISP pipeline | `MIT` (synthetic control) | 20 clusters (`120` items) | **Isolated** (`is_synthetic=True`; never pooled into natural totals) | Code tracked; outputs ignored |
| **M08 Disjoint Dev Optimization Corpus** | Wikimedia CC0 (`datasets/mission-08/`) | `CC0` | 12 clusters (`57` items) | Audited `0` SHA/title overlap & `min Hamming = 16` vs M07 | Kept offline in `data/raw/` |
| **M09 Static-Seed Video Benchmark** | `skimage.data` (`datasets/mission-09/`) | `BSD-0` / open scientific | 22 clusters (`240` clips) | `6` dev vs `16` confirmatory disjoint clusters | Script tracked; MP4s ignored |
| **M12-E1 `c2pa-rs` Official Fixtures** *(New)* | `contentauth/c2pa-rs/sdk/tests/fixtures` | `Apache-2.0 OR MIT` | 40 assets (`34` img + `6` mp4) | External ground-truth fixtures | Fetched to `data/raw/m12_c2pa_full/` |
| **M12-E2 `CocoGlide` External Benchmark** *(New)* | HuggingFace `nebula/CocoGlide` (`MS-COCO val2017` + GLIDE) | MS-COCO / Flickr research terms (**non-redistributable raw**) | `60` pairs (`120` imgs + masks) | Audited SHA-256 & `COCO val2017` IDs vs M05–M08 (`0` overlap; `TruFor` official held-out test set) | Kept strictly offline in `data/raw/m12_cocoglide/` |
| **M12-E3 Genuine Moving CC0 Video Corpus** *(New)* | Wikimedia Commons `Category:Videos from Pixabay` | `CC0` (verified per-file Wikimedia metadata) | `12` clusters (`72` clips) | Source-disjoint vs all `skimage` / Wikimedia still-image IDs | Kept strictly offline in `data/raw/m12_external_video/` |

## 2. Ground-Truth Mask, Model-Independence & Confounder Safeguards
- **Mask Polarity:** `CocoGlide` masks verified explicitly before evaluation (`0 = authentic`, `> 0 = GLIDE inpainted`).
- **Model-Training & Benchmark Independence Boundaries (`CocoGlide`):** `CocoGlide` (MS-COCO `val2017` + GLIDE text-guided inpainting under MS-COCO Terms of Use, non-redistributable raw) was created alongside `TruFor` (Guillaro et al., CVPR 2023) as an out-of-distribution test set for `TruFor`. Accordingly: (1) `CocoGlide` is external to CRYPTOLENS development/calibration splits (`0` SHA-256, `0` COCO-ID, and `min dHash Hamming = 8` overlap), (2) per Guillaro et al. (2023) it was not part of `TruFor`'s camera-model training data, yet (3) evaluating `TruFor` on `CocoGlide` is **not** an evaluation independent of `TruFor`'s own authors, whereas `SAFIRE` and `classical_ela_noise_v1` are independent of `CocoGlide`.
- **EULA-Gated Corpora Disclosure (`Columbia`, `CASIA v2`, `COVERAGE`, `FaceForensics++`, `DFDC`):** Automated HTTP download on Columbia DVMM returned `403`, `COVERAGE` OneDrive requires interactive browser download & non-commercial terms, and `FaceForensics++`/`CASIA` require EULA applications. Rather than bypassing EULAs/scraping interactive portals, CRYPTOLENS evaluates the openly accessible official `CocoGlide` (`TruFor` CVPR 2023 out-of-distribution benchmark) and documents gated-benchmark access boundaries honestly.
