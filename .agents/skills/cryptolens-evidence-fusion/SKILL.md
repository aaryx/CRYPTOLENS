---
name: cryptolens-evidence-fusion
description: Use when designing or auditing how CRYPTOLENS normalizes, reconciles, calibrates, or abstains across heterogeneous cryptographic, spatial, watermark, and passive forensic signals.
license: MIT
compatibility: Analytical & policy-engine design; requires no network access.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: decision-theory
---

# CRYPTOLENS Evidence Fusion

Reconciles independent cryptographic, spatial, watermark, and passive forensic signals without arbitrary score averaging, enforcing explicit conflict resolution, correlation awareness, and abstention.

## Scope Boundaries
- **In scope**: Evidence taxonomy & normalization, hard-evidence vs. probabilistic-evidence separation, conflict-resolution policies, missing-evidence handling, selective classification / abstention rules, dependency/correlation checks, and calibrated uncertainty communication.
- **Out of scope**: Individual detector implementations (`cryptolens-c2pa-provenance`, `cryptolens-spatial-integrity`, `cryptolens-watermarking`, `cryptolens-tamper-localization`) and signed JSON receipt formatting (`cryptolens-evidence-reporting`).

## Required Prerequisites
- Explicit epistemic tier for every evidence signal:
  1. **Cryptographic Fact** (signature math, hard hash binding, Merkle tile proof, PKI anchor check)
  2. **Proactive Recovery Hint** (soft-binding match, watermark ID + statistical FPR bound)
  3. **Statistical / Heuristic Indicator** (passive localizer probability map, JPEG/noise residual)
- Prohibition on unweighted or arbitrary linear weighted averaging across cryptographic and statistical scores (Rule 16).

## Step-by-Step Workflow
1. **Normalize into typed evidence atoms**: Represent each module output with `(modality, epistemic_tier, status, calibrated_confidence_or_none, failure_or_degradation_reason, assumptions)`.
2. **Enforce lexical / policy dominance rules**:
   - Cryptographic verification of hard bindings and trusted PKI overrides absence of watermark or noisy passive signals, while still surfacing declared edits (`c2pa.actions`).
   - A broken hard binding on a present, untampered-signature claim is an explicit `INTEGRITY_VIOLATION` regardless of a "clean" passive detector score.
   - Missing provenance (`ABSENT_PROVENANCE`) never becomes negative tampering evidence (`Rule 7`).
3. **Model signal dependence & correlation**: Never multiply p-values or treat two passive detectors trained on overlapping cues (or two outputs from the same model) as independent evidence.
4. **Define explicit conflict states**: When cryptographic provenance passes yet passive forensics flags an anomaly (or vice versa), emit `CONFLICTING_EVIDENCE` (e.g., "Valid signature from untrusted/compromised/post-edit workflow vs. passive anomaly") rather than averaging into "50% authentic".
5. **Enforce principled abstention**: Abstain (`INDETERMINATE / INSUFFICIENT_EVIDENCE`) whenever input degradation (severe compression/tiny resolution), missing trust anchors offline, or out-of-distribution uncertainty exceeds calibrated bounds.
6. **Produce human-interpretable rationales**: Link every fused verdict back to exact per-modality evidence atoms and stated assumptions.

## Security Considerations
- **Score-dilution attack**: If an attacker-controlled weighted average allows a high passive "clean" score (e.g., via diffusion laundering) to offset a broken cryptographic binding or revoked certificate, cryptographic security collapses.
- **False-certainty collapse**: Collapsing heterogeneous evidence into a single scalar "Authenticity Score: 87%" misleads journalists and investigators.

## Common Failure Cases
- **Naive weighted average**: `0.4 * c2pa + 0.3 * watermark + 0.3 * (1 - trufor)` (mathematically invalid across binary cryptographic facts and uncalibrated neural logits).
- **Double-counting correlated cues**: Treating Noiseprint++ and TruFor as independent confirmations.
- **Silent missing-signal penalty**: Penalizing legacy unsigned JPEGs for lacking C2PA/watermarks.

## Expected Output Format
- **Fused Verdict Structure**: `primary_verdict_category | epistemic_confidence_tier | evidence_atoms[] | conflict_flags[] | abstention_reason_if_any | human_summary_with_limits`

## Validation Requirements
- Unit & property tests covering all conflict combinations (e.g., Valid C2PA + Untrusted Signer + Clean Passive; Absent C2PA + Heavy Recompression -> Abstain; Valid Signature + Broken Hard Binding -> Integrity Violation).
- Risk-coverage and selective-classification evaluation verifying that abstention reduces misleading errors.

## Authoritative Reference Index
- Shafer (1976), *A Mathematical Theory of Evidence* (Dempster-Shafer considerations & independence pitfalls).
- Geifman & El-Yaniv (2017), *Selective Classification for Deep Neural Networks*, NeurIPS 2017.
- Guo et al. (2017), *On Calibration of Modern Neural Networks*, ICML 2017.
- CRYPTOLENS Permanent Operating Rules 6, 7, 8, 9, 16.

## Positive Activation Examples
- "Specify the reconciliation rule when a C2PA signature is mathematically valid but its certificate lacks revocation proof offline and TruFor flags a spliced face."
- "Design risk-coverage evaluation metrics for our abstention threshold."

## Negative Activation Examples
- "Implement SHA-256 Merkle leaf hashing in Rust." -> Use `cryptolens-spatial-integrity`.
- "Extract EXIF quantization tables from a JPEG." -> Use `cryptolens-image-forensics`.

## Cross-Skill Dependencies
- Consumes outputs from: `cryptolens-c2pa-provenance`, `cryptolens-pki-trust-policy`, `cryptolens-spatial-integrity`, `cryptolens-watermarking`, `cryptolens-tamper-localization`, `cryptolens-image-forensics`.
- Feeds into: `cryptolens-evidence-reporting`, `experimental-design`.
