---
name: cryptolens-adversarial-testing
description: Use when designing or executing authorized local attack simulations (metadata stripping, recompression, cropping, manifest corruption, watermark attacks, splicing, source substitution) against CRYPTOLENS fixtures.
license: MIT
compatibility: Authorized local test fixtures only; never targets external live systems.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: adversarial-evaluation
---

# CRYPTOLENS Adversarial Testing

Builds deterministic, authorized local attack suites to stress-test provenance validators, spatial proofs, watermarks, passive detectors, and evidence-fusion policies.

## Scope Boundaries
- **In scope**: Local synthetic/authorized attack generation (metadata stripping, JPEG/WebP/H.264 recompression, cropping/resizing/padding, screenshot simulation, JUMBF/CBOR manifest corruption, exclusion-range tampering, watermark removal/transplantation, tile permutation/collage substitution, generative inpainting on authorized media) with parameterized intensity and seed control.
- **Out of scope**: Attacking third-party websites/APIs, testing against unauthorized copyrighted/private media, or bypassing live security controls.

## Required Prerequisites
- Authorized, license-verified clean seed media and dedicated test signing keys (`*.test` only, never production CAs).
- Deterministic PRNG seed and exact transformation parameter logging (`cryptolens-reproducibility`).

## Step-by-Step Workflow
1. **Define threat-aligned attack taxonomy**: Map each perturbation directly to an entry in the threat model (e.g., T1 metadata strip, T2 recompression, T3 manifest mutation, T4 source tile substitution, T5 watermark transplantation, T6 localized splice/inpaint).
2. **Separate benign transforms from malicious edits**: Maintain distinct ground-truth labels (`benign_reencode`, `benign_crop`, `malicious_splice`, `metadata_tamper`) so benign-edit false positives are measured cleanly.
3. **Parameterize attack intensity**: Sweep controlled intensities (e.g., JPEG quality `95, 80, 60, 40`; crop ratio `0.95, 0.75, 0.5`; manipulated region area `1%, 5%, 20%`).
4. **Enforce input provenance & hash logging**: Record SHA-256 of clean input, exact transform spec/parameters, tool version (e.g., FFmpeg/Pillow), seed, and SHA-256 of generated adversarial fixture.
5. **Verify attack success / ground truth**: Inspect generated masks and fixtures to verify no label corruption or unintended artifacts.

## Security Considerations
- Keep test signing keys strictly isolated in disposable test fixtures (`test-fixtures/keys/`) with explicit non-production markers so they can never be mistaken for trusted CAs.
- Do not retain sensitive PII or unconsented human faces in test fixtures.

## Common Failure Cases
- **Conflating benign and adversarial edits**: Measuring "detection rate" on JPEG recompression as if recompression were malicious tampering.
- **Non-deterministic perturbations**: Omitting seeds/encoder versions (e.g., FFmpeg builds) and failing to reproduce exact degradation metrics.
- **Trivial-only manifest corruption**: Testing only random byte flips instead of semantic JUMBF box/exclusion-range/ingredient manipulation.

## Expected Output Format
- **Attack Fixture Manifest (JSON)**: `fixture_id | seed_asset_sha256 | attack_family | parameters | seed | tool_versions | output_sha256 | ground_truth_label | ground_truth_mask_sha256_or_null`

## Validation Requirements
- Re-running the fixture generator with identical seed and pinned tool versions produces identical output hashes (or documented deterministic tolerance for non-bitexact codecs).

## Authoritative Reference Index
- An et al. (2024), *WAVES* (`PMLR v235/an24a`).
- Ma et al. (2024), *IMDL-BenCo* (`arXiv:2406.10580`).
- CRYPTOLENS Preliminary Threat Model (`docs/threat-model/`).

## Positive Activation Examples
- "Build a parameterized JPEG quality + crop sweep script over our 10 authorized sample fixtures."
- "Create negative C2PA fixtures testing exclusion-range tampering and ingredient hash mismatch."

## Negative Activation Examples
- "Fuzz the JPEG parser for heap buffer overflows with cargo-fuzz." -> Use `cryptolens-media-parser-security` & `cargo-fuzz`.
- "Calculate sample size for statistical power." -> Use `statistical-power`.

## Cross-Skill Dependencies
- Requires: `cryptolens-reproducibility`, `cryptolens-dataset-governance`.
- Feeds into: `cryptolens-c2pa-provenance`, `cryptolens-watermarking`, `cryptolens-tamper-localization`, `cryptolens-evidence-fusion`.
