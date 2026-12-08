---
name: cryptolens-tamper-localization
description: Use when evaluating, benchmarking, calibrating, or deploying passive pixel-level manipulation localization models (such as TruFor or IMDL-BenCo baselines) in CRYPTOLENS.
license: MIT
compatibility: Requires Python/ONNX Runtime or PyTorch for execution; strictly honors upstream code/checkpoint licenses.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: computer-vision-forensics
---

# CRYPTOLENS Tamper Localization

Governs passive pixel-level forgery segmentation, reliability map interpretation, threshold calibration, cross-dataset validation, and license compliance.

## Scope Boundaries
- **In scope**: Passive manipulation localization models (e.g., TruFor, Noiseprint++, IMDL-BenCo baselines), pixel-level mask alignment, confidence/reliability maps, threshold calibration, small-region imbalance, out-of-distribution (OOD) / fully synthetic image behavior, and checkpoint licensing.
- **Out of scope**: Training custom neural networks during Mission 00, classical non-learned JPEG/EXIF heuristics alone (use `cryptolens-image-forensics`), and cryptographic tile proofs (use `cryptolens-spatial-integrity`).

## Required Prerequisites
- Verified model license and weight provenance (`cryptolens-model-governance`). Notably, verify non-commercial vs. permissive restrictions on checkpoints like TruFor before any integration.
- Predefined ground-truth mask protocol and cross-dataset split (`cryptolens-dataset-governance`).

## Step-by-Step Workflow
1. **Check model & checkpoint licenses first**: Inspect both code license and weight-checkpoint license (e.g., TruFor's research/non-commercial terms vs. open-source engine requirements) before selecting any baseline for integration.
2. **Audit input assumptions & resolution limits**: Document tiling/resizing behavior; resizing a 4K image to 512x512 destroys high-frequency noise residuals and erases small tampered regions.
3. **Separate localization mask from detection/reliability**: Inspect both the anomaly probability map and any auxiliary reliability/confidence map (e.g., TruFor's confidence map) to prevent homogeneous background textures from inflating false alarms.
4. **Calibrate thresholds on held-out splits**: Compute pixel F1, IoU, AUROC, and calibration error (ECE/Brier) across multiple datasets rather than tuning thresholds on the test set (avoiding IMDL evaluation pitfalls identified in `IMDL-BenCo`).
5. **Handle fully synthetic & OOD inputs explicitly**: A pixel-level tampering localizer trained to contrast authentic vs. spliced regions often fails or outputs near-0 / noisy masks on 100% AI-generated images (everything is synthetic, so there is no authentic reference region!).
6. **Guard against class imbalance**: Small manipulations (<2% of pixels) require pixel-F1/IoU reporting alongside positive-area stratified analysis, never raw pixel accuracy.

## Security Considerations
- **Adversarial evasion**: Gradient or black-box perturbations (and JPEG/diffusion laundering) can suppress localization heatmaps.
- **Heatmap misinterpretation**: Users routinely mistake a glowing red heatmap for deterministic proof of tampering (Rule 8). Always pair masks with uncertainty bounds and abstention thresholds.

## Common Failure Cases
- **In-domain overfitting**: High F1 on CASIAv2 test split collapsing on Columbia, CoMoFoD, CocoGlide, or social-recompressed media.
- **Metric leakage / fixed-0.5 threshold trap**: Comparing papers using incompatible threshold protocols (fixed 0.5 vs. per-image oracle F1).
- **Fully-synthetic blind spot**: Applying a splicing localizer to Midjourney/Flux whole-image synthesis and interpreting a blank mask as "authentic".

## Expected Output Format
- **Localization Evaluation Record**: `model_id | code_license | weight_license | input_handling | dataset_split | threshold_protocol | image_auroc | pixel_f1 | iou | ece | ood_behavior | license_compatibility`

## Validation Requirements
- Standardized evaluation protocol matching `IMDL-BenCo` fixed-protocol rules (no per-image oracle thresholding reported as realistic deployment performance).
- Cross-dataset testing across at least two manipulation families (classic splicing/copy-move and diffusion inpainting such as CocoGlide).

## Authoritative Reference Index
- Guillaro et al. (2023), *TruFor: Leveraging all-round clues for trustworthy image forgery detection and localization*, CVPR 2023 (`arXiv:2212.10957`, https://github.com/grip-unina/TruFor).
- Ma et al. (2024), *IMDL-BenCo: A Comprehensive Benchmark and Codebase for Image Manipulation Detection & Localization*, NeurIPS 2024 (`arXiv:2406.10580`, https://github.com/scu-zjz/IMDLBenCo).
- CRYPTOLENS Permanent Operating Rules 8, 14, 19.

## Positive Activation Examples
- "Compare fixed-threshold vs. calibrated pixel-F1 protocols for TruFor on CocoGlide."
- "Check whether TruFor's checkpoint license allows inclusion in an open-source commercial-compatible CLI."

## Negative Activation Examples
- "Build an ONNX Runtime WebGPU execution provider wrapper in TypeScript." -> Use `cryptolens-wasm-webgpu` / `cryptolens-onnx-inference`.
- "Verify a C2PA ingredient chain." -> Use `cryptolens-c2pa-provenance`.

## Cross-Skill Dependencies
- Requires: `cryptolens-model-governance`, `cryptolens-dataset-governance`, `cryptolens-reproducibility`.
- Feeds into: `cryptolens-evidence-fusion`, `cryptolens-onnx-inference`.
