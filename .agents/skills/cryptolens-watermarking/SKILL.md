---
name: cryptolens-watermarking
description: Use when analyzing fragile, semi-fragile, or robust digital watermarking (TrustMark, Watermark Anything, LIDMark, VideoSeal), payload error correction, watermark transplantation, or WAVES robustness benchmarks in CRYPTOLENS.
license: MIT
compatibility: Analytical guidance works offline; running watermark models requires reviewed runtime & license verification.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: digital-watermarking
---

# CRYPTOLENS Watermarking

Evaluates proactive watermarking schemes (fragile, semi-fragile, robust, and localized), explicitly accounting for prior-embedding requirements, transplantation attacks, and false-positive bounds.

## Scope Boundaries
- **In scope**: Fragile/semi-fragile authentication watermarks, robust neural watermarks (TrustMark, Watermark Anything, LIDMark, VideoSeal), ECC/payload capacity, bit error rate (BER), fixed-FPR detection, quality/imperceptibility (PSNR/SSIM/LPIPS), removal/regeneration/transplantation attacks, soft-binding identifier collisions, and WAVES benchmark methodology.
- **Out of scope**: Analyzing arbitrary unwatermarked media (use `cryptolens-image-forensics` / `cryptolens-tamper-localization`), C2PA hard-binding signatures alone (use `cryptolens-c2pa-provenance`).

## Required Prerequisites
- Clear separation between **proactive systems** (requiring an embedder at creation/export time) and **passive systems** (operating on arbitrary unsigned media).
- Fixed false-positive rate (FPR) target (e.g., `1e-4` or `1e-6`) before reporting detection rate.

## Step-by-Step Workflow
1. **Classify watermark class**: Distinguish fragile (breaks on any edit), semi-fragile (survives benign compression, localizes edits), robust global (recovers ID/soft-binding after transforms), and robust localized (e.g., WAM / LIDMark predicting spatial mask + per-region message).
2. **Audit capacity & ECC**: Record raw bit payload, error-correcting code (BCH/Reed-Solomon/LDPC), effective message bits, and collision probability if used as a C2PA soft-binding lookup key.
3. **Measure detection at fixed FPR**: Compute True Positive Rate at calibrated FPR (e.g., TPR@FPR=1e-4 on unwatermarked natural & synthetic negative controls) alongside BER on decoded payloads.
4. **Assess adversarial threat vectors**:
   - **Removal / laundering**: Diffusion regeneration, adversarial perturbation, neural codecs, crop/resize, screen-capture (as benchmarked in WAVES).
   - **Watermark transplantation (forging)**: Copying residual watermark signal or extracting & re-injecting a benign creator's watermark into fabricated content.
   - **Reference resolution risk**: Verify whether the recovered watermark ID resolves to a genuine, non-colliding provenance manifest (soft-binding verification).
5. **Quantify quality vs. robustness trade-off**: Report PSNR, SSIM, and perceptual LPIPS/FID distortion alongside survival curves.

## Security Considerations
- **Public embedder/detector asymmetry**: If model weights are open-source and public, an adversary has white-box access to craft gradient removal OR watermark transplantation attacks unless secret keys/cryptographic bindings protect payload verification.
- **Missing watermark != tampered**: Unwatermarked images from legacy cameras never carry proactive watermarks.

## Common Failure Cases
- **Comparing proactive and passive systems apples-to-oranges**: Evaluating a watermark localizer against TruFor without stating the prior-embedding assumption.
- **Unbounded false positives**: Interpreting arbitrary decoded bitstrings (random noise decoding to a 32/100-bit string) without statistical p-value / bit-matching threshold gating.
- **Ignoring transplantation**: Assuming a recovered valid watermark ID proves that *these pixels* came from that source without binding image semantics or perceptual hashes.

## Expected Output Format
- **Watermark Evaluation Record**: `scheme | category (FRAGILE/SEMI_FRAGILE/ROBUST_GLOBAL/ROBUST_LOCAL) | payload_bits | ecc | tpr_at_fixed_fpr | ber_under_attacks | psnr_ssim_lpips | transplantation_resistance | license`

## Validation Requirements
- Evaluate unwatermarked negative controls to empirically establish FPR and bit-match null distribution.
- Stress-test under WAVES-style distortion categories (traditional compression/geometry, regeneration/diffusion, adversarial).

## Authoritative Reference Index
- Bui et al. (2023), *TrustMark: Universal Watermarking for Arbitrary Resolution Images* (`arXiv:2311.18297`, https://github.com/adobe/trustmark).
- Sander et al. (2024), *Watermark Anything with Localized Messages*, Meta FAIR (https://github.com/facebookresearch/watermark-anything).
- LIDMark (2026), *All in One: Unifying Deepfake Detection, Tampering Localization, and Source Tracing with a Robust Landmark-Identity Watermark* (`arXiv:2602.23523`, https://github.com/vpsg-research/LIDMark).
- Fernandez et al. (2024), *Video Seal: Open and Efficient Video Watermarking* (https://github.com/facebookresearch/videoseal).
- An et al. (2024), *WAVES: Benchmarking the Robustness of Image Watermarks*, ICML 2024 (`PMLR v235/an24a`, https://wavesbench.github.io/).
- Preda (2013), *Measurement* (`10.1016/j.measurement.2012.07.010`); Qi & Xin (2015), *JVCIR* (`10.1016/j.jvcir.2015.05.006`).

## Positive Activation Examples
- "Analyze whether WAM watermark transplantation defeats provenance recovery without a soft-binding hash."
- "Design a fixed-FPR negative-control test for TrustMark payload detection."

## Negative Activation Examples
- "Parse JUMBF boxes in a signed MP4." -> Use `cryptolens-c2pa-provenance`.
- "Configure Rust proptest for Merkle leaf serialization." -> Use `cryptolens-spatial-integrity` / `property-based-testing`.

## Cross-Skill Dependencies
- Pairs with: `cryptolens-adversarial-testing`, `cryptolens-c2pa-provenance`, `cryptolens-model-governance`, `cryptolens-evidence-fusion`.
