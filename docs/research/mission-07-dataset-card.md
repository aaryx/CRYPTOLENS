# Dataset Card: CRYPTOLENS Mission 07 Evaluation Corpus (`cryptolens.m07_source_manifest.v1`)

## 1. Intended Use & Scientific Scope
- **Purpose:** Confirmatory empirical evaluation of CRYPTOLENS hybrid evidence reconciliation (`cryptolens_v2_nexus_abstain`), authenticated spatial Merkle commitments, TrustMark Q watermarking, classical passive forensics, optional CC-BY-4.0 SAFIRE, and research-only TruFor localization across independent source clusters (`N = 190`).
- **Out-of-Scope Uses:** Training commercial detectors; attributing authenticity solely from missing metadata; generalizing synthetic/procedural domain-shift results to real camera captures.

## 2. Corpus Composition & Deduplication Protocol
- **Natural & Public Stratum (`N = 170` clusters):** `160` CC0/Public-Domain natural camera photographs across six distinct Wikimedia Commons upstream sources (`Unsplash`, `Pixabay`, `Pexels`, `Pxhere`, `Pixnio`, `Mike Peel`) plus `10` disjoint BSD-0/PD `scikit-image` images.
- **Procedural Domain-Shift Control Stratum (`N = 20` clusters):** Explicitly labeled `is_synthetic=True` scenes auditing passive detector calibration shift (`RR-M06-02`).
- **Leakage & Near-Duplicate Hygiene:**
  1. Every candidate image was checked against all prior Mission 05 (`datasets/forensics`) and Mission 06 (`datasets/pilot`) images using both exact `SHA-256` equality and `64-bit DCT pHash` Hamming distance ($\le 8$ bits rejected).
  2. Wikimedia filenames sharing normalized 4-token title stems (`_prefix_stem`) were deduplicated to eliminate burst/same-scene photo clusters.
  3. Every derived test variant (`authentic`, `benign_recompress`, `stripped`, `tampered_splice/copymove`, `adversarial_pki/transplant`, `degraded_boundary`) inherits its parent `source_cluster_id` (`m07_src_XXX`) so statistical tests treat the `source_cluster_id`, never individual image derivatives, as the unit of independence.

## 3. Mask Semantics & Redistribution Boundaries
- **Masks:** Stored deterministically as 8-bit grayscale PNG (`0 = unmodified pixel`, `255 = modified pixel`) computed directly against the exact pre-tamper byte-level canvas (`mask = (cand_rgb != ref_rgb).any(axis=2)`).
- **Redistribution & Privacy:** Third-party CC0 photos and research-only `TruFor` test samples remain strictly in `.gitignore`-protected `data/raw/` and are never pushed to GitHub. Any user can reproduce the manifest deterministically via `python scripts/acquire_m07_datasets.py`.
