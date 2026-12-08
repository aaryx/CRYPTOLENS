# CRYPTOLENS — Mission 03 Brief (Authorized Handoff Proposal — NOT YET STARTED)

> **Rule 20 Notice:** This document is a strictly scoping/planning brief generated at closure of Mission 02 AXIOMA. Do NOT begin executing Mission 03 tasks without explicit user authorization.

## Recommended Mission 03 Objectives

1. **Spatial Integrity & Authenticated Tile Proofs (Rust + Python Parity)**:
   - Implement domain-separated Merkle tile authentication in `cryptolens-spatial` (`#(image_id, width, height, row, col)`) binding `ROOT_ONLY` vs `SUBSET_PROOFS` vs `FULL_LEAVES` semantics into `cryptolens-policy`.
   - Enforce tamper localization fidelity without conflating spatial hash breaks with semantic fraud (`Rule 9`).
2. **Calibrated Passive & Watermark Evidence Ingestion**:
   - Audit licensed third-party detector/watermark candidates (`TruFor` research license vs permissive replacements via `cryptolens-model-governance`) with SHA-256 weight digests and safe `.onnx` / `.safetensors` serialization.
   - Close Mission 01/02 Python branch gap (`BA-01`: `reconciliation.py` `43->45` uncalibrated watermark default and dead branch `226->229`) via explicit uncalibrated-watermark policy failure tests.
3. **Full Pre-Registered Empirical Benchmark (`>= 150` Cluster Cohort)**:
   - Execute pre-registered ablation protocol comparing Provenance-only, Passive-only, Watermark-only, Linear Averaging baseline, and Typed Conflict-Aware Policy across benign post-processing, stripping, splicing, and diffusion laundering (measuring MVR, AURC, ECE, latency, and publishing all negative results per `Rule 13`).
4. **Linux CI `cargo-fuzz` + `cargo-llvm-cov` Activation**:
   - Run the existing `fuzz/` `libfuzzer-sys` + ASan harnesses and `cargo-llvm-cov` branch coverage in a clean Linux CI / repaired WSL2 runner.
