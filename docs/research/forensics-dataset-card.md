# CRYPTOLENS Mission 05 — Passive Forensics Development & Pilot Dataset Card (`M05-T04`)

**Corpus Identifier:** `cryptolens-spectra-forensics-dev-pilot-v1`  
**Manifest:** [manifest.json](file:///d:/Project/CRYPTOLENS/datasets/forensics/manifest.json)  
**Builder:** [build_forensics_corpus.py](file:///d:/Project/CRYPTOLENS/datasets/forensics/build_forensics_corpus.py)  
**Primary Skills Applied:** `cryptolens-dataset-governance`, `experimental-design`, `cryptolens-reproducibility`, `cryptolens-research-integrity`

---

## 1. Purpose & Strict Scope Limits

This corpus supports **Mission 05 (`SPECTRA`) development, calibration, and pilot comparison ONLY**. It remains strictly disjoint from `datasets/pilot` (Mission 01) and the future preregistered Mission 07 powered benchmark cohort.

> **Epistemic Constraint:** Results measured on these `16` source clusters (`100` total derived + synthetic assets) validate calibration plumbing, localization alignment, benign false-positive susceptibility, and cross-signal watermark interactions. They must **NOT** be represented as large-scale in-the-wild accuracy across commercial social-media platforms (`Rule 19`).

## 2. Source Composition & Licenses

- **Real Optical Captures (`8` independent sources bundled offline in `scikit-image`):**
  - `calibration` split (`4` optical captures): `astronaut` (`PublicDomain-NASA`), `coffee` (`CC0-1.0`), `hubble_deep_field` (`PublicDomain-NASA`), `retina` (`PublicDomain-Research`).
  - `pilot_eval` split (`4` optical captures): `chelsea` (`CC0-1.0`), `rocket` (`PublicDomain-NASA`), `immunohistochemistry` (`CC0-1.0`), `stereo_motorcycle_left` (`Middlebury-Research-CC`).
  - **Explicit Deduplication Exclusion:** `skimage.data.cat()` was intentionally excluded because it is an identical image alias of `skimage.data.chelsea()`, eliminating source-alias leakage.
- **Controlled Camera-ISP Procedural Captures (`4` sources):** `proc_isp_01..02` (`calibration`) and `proc_isp_03..04` (`pilot_eval`, `CC0-1.0`, seeds `5001..5004`).
- **Disjoint Cross-Quality Donor Patches (`calibration` seed `7701`, `pilot_eval` seed `7702`):** Compressed at `Q=60` prior to splicing so splicing regions contain genuine JPEG quantization inconsistency vs clean backgrounds.
- **Separate Whole-Image Synthetic Category (`4` sources, `mask_file = null`):** `fsyn_00_cal`, `fsyn_01_cal`, `fsyn_02_eval`, `fsyn_03_eval` (`mask_origin = "NOT_APPLICABLE_WHOLE_SYNTHETIC"`), honoring M05-T04's prohibition against inferring pixel tampering masks merely from whole-image synthesis.

## 3. Manipulation & Benign Transformation Taxonomy (`8` variants per base source)

| Variant Suffix | Ground-Truth Category | Pixel Mask Origin | Purpose |
|---|---|---|---|
| `_authentic` | `authentic` | `NONE_AUTHENTIC_OR_BENIGN` | Unmanipulated camera baseline |
| `_benign_jpeg82` | `benign_edit_jpeg` | `NONE_AUTHENTIC_OR_BENIGN` | Single-pass JPEG false-positive control |
| `_benign_crop_bright` | `benign_edit_geometry` | `NONE_AUTHENTIC_OR_BENIGN` | Benign `88%` crop/resize + `1.08x` brightness |
| `_copymove` | `copy_move` | `EXACT_BINARY_MANIPULATION_MASK` | `80x80` internal shifted clone |
| `_splice_q60` | `splicing` | `EXACT_BINARY_MANIPULATION_MASK` | `100x100` `Q=60` disjoint donor splice + `Q=92` re-save |
| `_object_insert` | `object_insertion` | `EXACT_BINARY_MANIPULATION_MASK` | `64x64` unmatched noise-distribution insertion |
| `_inpaint_telea` | `inpainting_removal` | `EXACT_BINARY_MANIPULATION_MASK` | `70x80` OpenCV Telea object removal/inpainting |
| `_controlled_blend` | `controlled_generative_style_edit` | `EXACT_BINARY_MANIPULATION_MASK` | `80x80` Poisson seamless clone (`NORMAL_CLONE`) |

## 4. Training-Overlap Disclosure

Because `skimage.data` images (`astronaut`, `chelsea`, `coffee`, `rocket`) are longstanding public benchmark photos, potential overlap with `SAFIRE` (`Segment Anything SA-1B` / `tampCOCO` / `CASIA`) or `TruFor` (`CASIA` / `IMD2020` / `tampCOCO`) upstream pretraining/backbone encoders cannot be excluded (`training_overlap_risk: "unknown_public_skimage_or_zero_procedural"`). Mission 05 explicitly discloses this uncertainty in calibration and benchmark reports (`Rule 13`).
