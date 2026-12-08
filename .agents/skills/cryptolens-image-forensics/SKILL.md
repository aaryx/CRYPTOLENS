---
name: cryptolens-image-forensics
description: Use when analyzing passive image forensic signals such as JPEG quantization inconsistencies, noise residuals, resampling artifacts, copy-move clues, EXIF/metadata mismatches, or benign post-processing false positives in CRYPTOLENS.
license: MIT
compatibility: Classical CV/forensic analysis uses OpenCV/Pillow/SciPy locally; no network required.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: digital-forensics
---

# CRYPTOLENS Image Forensics

Evaluates classical and signal-level image forensic cues while guarding against false positives from benign post-processing and computational photography.

## Scope Boundaries
- **In scope**: JPEG DCT/quantization-table analysis, double-compression artifacts, Error Level Analysis (ELA) limits, noise residual / PRNU / Noiseprint++ concepts, resampling periodicity, copy-move keypoint/block cues, metadata-pixel consistency checks, and benign computational photography / ISP confounders.
- **Out of scope**: Deep-learning segmentation training/calibration (use `cryptolens-tamper-localization`), C2PA cryptographic validation (use `cryptolens-c2pa-provenance`), and cross-modality decision policies (use `cryptolens-evidence-fusion`).

## Required Prerequisites
- Knowledge of container & re-encoding history (platform download vs. camera original) and bounded image decoding (`cryptolens-media-parser-security`).
- Strict understanding that passive forensic cues are **statistical indicators, never cryptographic proofs** (Rule 8).

## Step-by-Step Workflow
1. **Inspect container & quantization tables**: Extract JPEG DQT tables, chroma subsampling (`4:4:4`, `4:2:2`, `4:2:0`), progressive vs baseline encoding, and EXIF software tags (`Adobe`, `Google`, `Apple`, `WhatsApp`).
2. **Check metadata vs. pixel coherence**: Compare EXIF dimensions, thumbnail digest/aspect, software signatures, and ICC profiles against decoded pixel properties without trusting EXIF timestamps as authoritative.
3. **Evaluate signal-level residuals**: Compute noise residuals, blockiness/double-JPEG histograms, or resampling spectra on bounded tiles; note global re-encoding history that masks earlier edits.
4. **Screen for benign confounders**: Check whether observed anomalies match HDR+ multi-frame fusion, computational bokeh/portrait blur, lens distortion correction, social-media transcoding, or cropping/resizing.
5. **Quantify uncertainty & abstain when degraded**: If the image has been heavily recompressed (e.g., Q < 60 or downscaled < 512px) or washed through a neural upscaler, downgrade confidence or abstain rather than emitting sharp anomaly claims.

## Security Considerations
- **Counter-forensics & adversarial smoothing**: Re-saving through a social platform or adding calibrated sensor-like noise erases PRNU and DCT double-compression signatures.
- **ELA misuse**: Naive Error Level Analysis routinely triggers false positives on high-contrast edges, text overlays, and synthetic gradients; never present ELA alone as tampering evidence.

## Common Failure Cases
- **Computational photography false positives**: Flagging smartphone Portrait mode, semantic sky enhancement, or Night Sight as malicious splicing.
- **Thumbnail/EXIF mismatch overreach**: Treating benign editor thumbnail omission or aspect crop as proof of deceptive forgery.
- **Double-JPEG misattribution**: Confusing standard export-then-upload recompression with localized splicing.

## Expected Output Format
- **Forensic Signal Record**: `signal_family | observed_anomaly | compression_context | benign_confounders_checked | reliability_grade (HIGH/LOW/UNRELIABLE) | non_cryptographic_disclaimer`

## Validation Requirements
- Evaluate false-positive rates on benign post-processed images (re-saved JPEG, HDR smartphone capture, social platform transcodes) alongside manipulated fixtures (`cryptolens-adversarial-testing`).

## Authoritative Reference Index
- Farid, H. (2016), *Photo Forensics*, MIT Press.
- Cozzolino & Verdoliva (2020), *Noiseprint: A CNN-Based Camera Model Fingerprint*, IEEE TIFS.
- Guillaro et al. (2023), *TruFor*, CVPR 2023 (`arXiv:2212.10957`).
- Forensically reference suite: https://29a.ch/photo-forensics/

## Positive Activation Examples
- "Explain why JPEG quantization analysis fails after WhatsApp recompression."
- "Audit whether Portrait-mode depth blur causes false positives in our noise-residual detector."

## Negative Activation Examples
- "Verify the COSE_Sign1 signature inside a JUMBF c2pa box." -> Use `cryptolens-c2pa-provenance`.
- "Compute pixel F1 and IoU for TruFor on CASIA v2." -> Use `cryptolens-tamper-localization`.

## Cross-Skill Dependencies
- Pairs with: `cryptolens-tamper-localization`, `cryptolens-media-parser-security`, `cryptolens-evidence-fusion`.
