---
name: cryptolens-reproducibility
description: Use when configuring deterministic experiments, capturing environment snapshots, pinning dataset/model hashes, preserving raw metrics, or reporting statistical uncertainty in CRYPTOLENS.
license: MIT
compatibility: Local filesystem & CLI tooling; requires no network access.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: reproducible-research
---

# CRYPTOLENS Reproducibility

Ensures every CRYPTOLENS experiment, feasibility check, and benchmark run is deterministic, environment-documented, hash-pinned, and statistically honest.

## Scope Boundaries
- **In scope**: Deterministic config serialization, PRNG seed pinning (`PYTHONHASHSEED`, NumPy/random/Rust RNG seeds), SHA-256 dataset & model artifact manifests, toolchain/hardware/execution-provider snapshots, raw per-sample output preservation, confidence intervals, and cross-environment repeatability checks.
- **Out of scope**: Dataset license/consent auditing alone (use `cryptolens-dataset-governance`) or statistical test selection theory alone (use `statistical-analysis`).

## Required Prerequisites
- Pinned toolchain manifest (`environment/toolchain-manifest.json`) and lockfiles (`Cargo.lock`, `uv.lock`/`requirements.txt`).
- Unique experiment run ID (`YYYYMMDD-HHMMSS-<slug>`).

## Step-by-Step Workflow
1. **Freeze configuration & seeds**: Write the complete experiment config (thresholds, batch sizes, seeds, model IDs, split IDs) to an immutable JSON/YAML run manifest before execution.
2. **Pin artifact hashes**: Record SHA-256 digests of every input dataset manifest, test fixture, and model file (`*.onnx`). Refuse to run on unverified hashes.
3. **Capture runtime environment**: Record OS, CPU, RAM, GPU driver, Rust/Python versions, execution provider (CPU vs CUDA vs WebGPU), and git commit SHA (`git rev-parse HEAD`).
4. **Preserve raw outputs**: Store per-sample predictions, latencies (`p50`, `p95`), peak memory, and exit codes alongside aggregated metrics so downstream re-analysis never requires re-running.
5. **Report uncertainty & failure rates**: Pair summary means/F1/AUROC with bootstrap confidence intervals or standard deviations across seeds/folds, and log any crashed/skipped samples explicitly.
6. **Verify cross-environment parity**: Re-run a deterministic subset on a second backend (e.g., native CPU vs browser WASM/WebGPU) and record exact max absolute / relative numerical deltas.

## Security Considerations
- Never store secret tokens, private signing keys, or raw user PII inside reproducible run bundles.
- Verify artifact hashes before loading model files or benchmark inputs.

## Common Failure Cases
- **Silent nondeterminism**: GPU non-deterministic kernels, unsorted `glob` file ordering, or unseeded sampling causing metric drift.
- **Lost raw logs**: Saving only a summary table and discarding per-image logits/outcomes.
- **Environment drift**: Reporting numbers obtained after an unrecorded dependency upgrade.

## Expected Output Format
- **Experiment Manifest (JSON)**: `run_id | git_commit | seed | config_sha256 | dataset_hashes | model_hashes | hardware_backend | raw_results_path | summary_with_ci`

## Validation Requirements
- Re-executing the deterministic run script with the same manifest reproduces identical cryptographic outputs and metric aggregates within documented floating-point tolerance.

## Authoritative Reference Index
- ACM Artifact Review and Badging v1.1.
- Pineau et al. (2021), *Improving Reproducibility in Machine Learning Research*, JMLR.
- CRYPTOLENS Permanent Operating Rules 4, 12, 18.

## Positive Activation Examples
- "Generate the reproducibility manifest for our native vs. WASM feasibility check."
- "Record environment snapshots and SHA-256 hashes before running the ablation benchmark."

## Negative Activation Examples
- "Inspect a dataset's redistribution license." -> Use `cryptolens-dataset-governance`.
- "Write a Rust parser fuzz target." -> Use `cryptolens-media-parser-security`.

## Cross-Skill Dependencies
- Works with: `experimental-design`, `statistical-analysis`, `cryptolens-dataset-governance`, `cryptolens-model-governance`, `verification-before-completion`.
