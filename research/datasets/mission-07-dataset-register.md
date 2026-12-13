# CRYPTOLENS — Mission 07 Dataset Register (`M07-T04`, `M07-T05`)

**Manifest:** [`datasets/mission-07/dataset-manifest.json`](file:///d:/Project/CRYPTOLENS/datasets/mission-07/dataset-manifest.json)  
**Acquisition Script:** [`scripts/acquire_m07_datasets.py`](file:///d:/Project/CRYPTOLENS/scripts/acquire_m07_datasets.py)  
**GitHub Redistribution Rule:** Raw downloaded image files live exclusively under gitignored `data/raw/`. Only provenance metadata, licenses, SHA-256 digests, and reproducible construction scripts are committed to Git.

---

| Stratum / Corpus ID | Origin & URL / Package | Clusters ($N$) | Verified License | Redistribution | Overlap Audit vs. M05/M06 (`fsrc_00..11`, `src_00..05`) | Role in Mission 07 |
|---|---|---|---|---|---|---|
| **`natural_photography` (Unsplash CC0)** | Wikimedia Commons `Category:Images from Unsplash` | `50` | `CC0` (`48`) / `Public domain` (`2`, verified per-file metadata) | Permitted per CC0/PD (raw media kept offline in `data/raw/`) | `0` SHA-256 overlaps, pHash Hamming $> 8$ across all prior sources | Primary natural-image confirmatory corpus |
| **`natural_photography` (Pixabay CC0)** | Wikimedia Commons `Category:Images from Pixabay` | `45` | `CC0` (verified per-file metadata) | Permitted per CC0 (kept in `data/raw/`) | `0` overlaps, pHash Hamming $> 8$ | Primary natural-image confirmatory corpus |
| **`natural_photography` (Pexels CC0)** | Wikimedia Commons `Category:Files from Pexels` | `25` | `CC0` / `Public domain` (verified per-file metadata) | Permitted (kept in `data/raw/`) | `0` overlaps, pHash Hamming $> 8$ | Primary natural-image confirmatory corpus |
| **`natural_photography` (Pxhere CC0)** | Wikimedia Commons `Category:Images from Pxhere` | `20` | `CC0` (verified per-file metadata) | Permitted (kept in `data/raw/`) | `0` overlaps, pHash Hamming $> 8$ | Primary natural-image confirmatory corpus |
| **`natural_photography` (Pixnio CC0)** | Wikimedia Commons `Category:Images from Pixnio` | `10` | `CC0` (verified per-file metadata) | Permitted (kept in `data/raw/`) | `0` overlaps, pHash Hamming $> 8$ | Primary natural-image confirmatory corpus |
| **`natural_photography` (Mike Peel CC0)** | Wikimedia Commons `Category:Photos by Mike Peel with CC-0` | `10` | `CC0` (verified per-file metadata) | Permitted (kept in `data/raw/`) | `0` overlaps, pHash Hamming $> 8$ | Natural camera diversity check |
| **`public_domain_disjoint`** | `scikit-image` (`camera`, `clock`, `colorwheel`, `coins`, `grass`, `gravel`, `horse`, `moon`, `page`, `brick`) | `10` | `BSD-0 / PublicDomain` | Permitted | Strictly excluded M05/M06 fixtures (`astronaut`, `coffee`, `hubble_deep_field`, `retina`, `chelsea`, `cat`, `rocket`, `immunohistochemistry`, `stereo_motorcycle`) | Public-domain baseline controls |
| **`procedural_isp_domain_shift`** | Deterministic NumPy/PNG procedural ISP generator (`seeds 7700..7719`) | `20` | `MIT` (CRYPTOLENS Synthetic Control) | Permitted (code tracked; outputs in `data/raw/`) | Zero overlap | Isolated domain-shift negative control (`is_synthetic=True`; never pooled unlabelled with natural photos) |
| **`c2pa_official_fixtures`** | `contentauth/c2pa-rs/sdk/tests/fixtures` (`15` JPG/PNG assets) | `15` assets | `Apache-2.0 OR MIT` | Permitted per upstream license (fetched via script into `data/raw/`) | External ground-truth fixtures | Cross-validator C2PA external smoke verification |
| **`trufor_external_samples`** | `grip-unina/TruFor/test_docker/images` (`pristine1/2`, `tampered1/2`) | `4` assets | **Research-Only / Non-Commercial** | **Prohibited** in OSS repo (kept strictly offline in `data/raw/`) | External benchmark sanity images | Research-only TruFor external localization check (`allow_research_models=True`) |

**Grand Source-Cluster Total (`m07_src_000..189`):** **`190` independent source clusters** (`170` natural/public + `20` isolated procedural ISP controls).
