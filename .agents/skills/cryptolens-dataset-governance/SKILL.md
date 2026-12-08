---
name: cryptolens-dataset-governance
description: Use when evaluating dataset licenses, privacy/consent constraints, train/val/test leakage, near-duplicate images, class imbalance, or data retention policies for CRYPTOLENS benchmarks.
license: MIT
compatibility: Offline governance & local metadata/hash checks; requires no bulk downloads.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: data-governance
---

# CRYPTOLENS Dataset Governance

Prevents legal, ethical, and methodological contamination across forensic and provenance datasets.

## Scope Boundaries
- **In scope**: License & redistribution review, human-subject/privacy & consent assessment, dataset version pinning, ground-truth mask audit, strict train/val/test & source-image separation, near-duplicate detection (exact SHA-256 + perceptual hash clustering), class-balance reporting, and local cache retention rules.
- **Out of scope**: Bulk dataset downloading during Mission 00 (prohibited), neural network training, and model checkpoint governance (use `cryptolens-model-governance`).

## Required Prerequisites
- Primary source paper, official repository/portal URL, and exact license text for every candidate dataset.
- Clear distinction between datasets permitted for local research evaluation vs. datasets restricted from redistribution or commercial derivatives.

## Step-by-Step Workflow
1. **Audit license & terms of use**: Record exact license (e.g., CC BY 4.0, non-commercial research agreement, EULA-gated like FaceForensics++) and verify whether redistribution, benchmark caching, or derived model distribution is allowed.
2. **Assess privacy & consent**: Flag datasets containing identifiable human faces, scraped personal photos, or sensitive OSINT imagery; apply minimization and prohibit committing raw third-party media to version control.
3. **Verify ground-truth integrity**: Inspect mask conventions (e.g., 0=authentic vs 255=tampered, binary vs soft alpha edges, resolution mismatches between mask and image).
4. **Prevent source-image & duplicate leakage**: Group splits by original source image / camera / video ID and run exact + perceptual deduplication (`SHA-256` + dHash/pHash) across train, calibration, and test splits.
5. **Document class & manipulation balance**: Record authentic vs. tampered counts, tampered pixel area distribution, and codec/resolution biases (e.g., Columbia uncompressed TIFF vs. CASIA JPEG).
6. **Enforce retention & `.gitignore` boundaries**: Keep downloaded dataset archives strictly in ignored local storage (`data/raw/`), recording only hashed manifests in git.

## Security Considerations
- Treat third-party dataset archives as untrusted input (`cryptolens-media-parser-security`); validate archive extraction against path traversal ("Zip Slip") and decompression bombs.
- Respect EULA access controls; never mirror gated datasets publicly.

## Common Failure Cases
- **Train/test source leakage**: Splitting augmented or differently cropped versions of the same base photo across calibration and test sets.
- **Silent codec confounding**: Authentic images encoded in PNG while tampered images are encoded in JPEG, allowing detectors to cheat via file compression artifacts rather than manipulation cues.
- **Mask inversion bug**: Inverting `0` and `255` ground-truth masks across datasets (e.g., CoMoFoD vs CASIA), silently flipping F1/IoU metrics.

## Expected Output Format
- **Dataset Register Entry**: `dataset_id | origin_paper | license | access_restrictions | redistribution_allowed | media_types | manipulation_types | ground_truth_format | known_confounders | approved_split_role`

## Validation Requirements
- Automated split-integrity check confirming zero overlapping `SHA-256` or source-cluster IDs between calibration/validation and held-out test sets.
- Explicit mask-convention unit test per dataset adapter.

## Authoritative Reference Index
- Gebru et al. (2021), *Datasheets for Datasets*, CACM.
- Ma et al. (2024), *IMDL-BenCo* (`arXiv:2406.10580`).
- CRYPTOLENS Permanent Operating Rules 12, 14.

## Positive Activation Examples
- "Audit the license and mask conventions of CASIA v2, Columbia, CoMoFoD, and CocoGlide before adding them to the benchmark register."
- "Check for codec confounding between authentic and tampered splits."

## Negative Activation Examples
- "Verify a PyTorch model's HuggingFace safetensors hash." -> Use `cryptolens-model-governance`.
- "Calculate statistical power for comparing two detectors." -> Use `statistical-power`.

## Cross-Skill Dependencies
- Pairs with: `exploratory-data-analysis`, `cryptolens-reproducibility`, `cryptolens-adversarial-testing`, `cryptolens-research-integrity`.
