# CRYPTOLENS — Mission 04 Brief (Authorized Handoff Proposal — NOT YET STARTED)

> **Rule 20 Notice:** This document is a strictly scoped handoff proposal produced at closure of **Mission 03: SPATIUM**. Do **NOT** begin executing Mission 04 tasks until explicitly authorized by the user.

## Recommended Mission 04 Objectives: Watermarking, Passive Tamper Localization & Full Empirical Cohort Evaluation

### 1. Required Mandatory Skills for Mission 04 Tasks

| Planned Work Package | Primary Skills Required (from `.agents/skills/`) | Supporting Skills |
|---|---|---|
| Watermark Integration & Adversarial Attacks | `cryptolens-watermarking`, `cryptolens-adversarial-testing`, `cryptolens-applied-cryptography`, `gravitas-highstakes` | `rust-best-practices`, `property-based-testing` |
| Passive Tamper Localization & Model Licensing | `cryptolens-tamper-localization`, `cryptolens-image-forensics`, `cryptolens-model-governance`, `cryptolens-onnx-inference` | `cryptolens-reproducibility`, `verification-before-completion` |
| Non-Averaging Fusion Calibration & Statistical Evaluation | `cryptolens-evidence-fusion`, `experimental-design`, `statistical-analysis`, `statistical-power`, `cryptolens-dataset-governance` | `scientific-critical-thinking`, `scientific-visualization`, `cryptolens-research-integrity` |
| WASM Optimization (`wasm-opt`) & Privacy Audit | `cryptolens-wasm-webgpu`, `cryptolens-privacy-engineering`, `audit-context-building` | `supply-chain-risk-auditor`, `systematic-debugging` |

### 2. Core Mission 04 Scope

1. **Proactive Watermarking & WAVES-Style Stress Testing**:
   - Evaluate permissive-compatible open watermarking systems (`TrustMark` [MIT], `Watermark Anything` [MIT], vs `VideoSeal`/`LIDMark` license compatibility) in an isolated inference harness.
   - Measure Bit Error Rate (BER), payload recovery after compression/crop/blur/diffusion-style laundering, false positives, and watermark transplantation defense (`CF-01` / `CF-02` conflicts).
   - Enforce pre-signing ordering: watermark embedding strictly precedes C2PA + Spatial commitment signing so hard bindings cover watermarked pixels.
2. **Passive Manipulation Localization & Model Governance**:
   - Audit checkpoint & code licenses (`TruFor` NC-only research license vs permissive Apache/MIT ONNX models), pin exact SHA-256 weight digests in model cards, verify `.onnx`/`.safetensors` (zero `.pt`/pickle runtime loading), and validate empirical score calibration (`ECE`, `Brier`, FPR at fixed operating point).
3. **Full Preregistered `>= 150`-Cluster Ablation Benchmark**:
   - Execute the preregistered study in `research/methodology/benchmark-preregistration.md` cleanly across source-grouped splits comparing: (A) C2PA-only, (B) Watermark-only, (C) Passive-only, (D) Calibrated Score-Fusion baseline, (E) CRYPTOLENS Typed Conflict-Aware Reconciliation (with & without Spatial Merkle Proofs), preserving all null and negative findings (`Rule 13`).
4. **Linux CI `cargo-fuzz` + `cargo-llvm-cov` Activation & WASM Binary Reduction**:
   - Trigger `fuzz/` targets (`fuzz_media_ingest`, `fuzz_spatial_canonical`, `fuzz_spatial_proof`, etc.) cleanly on Linux CI without altering the host's untouched broken WSL2 Debian environment.
   - Investigate Rust `target_features` + `wasm-opt -Oz` build flags to compress WASM footprint well below the `6.27 MB` `--no-opt` baseline before Mission 05 Chrome Extension integration.
