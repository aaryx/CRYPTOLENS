# CRYPTOLENS Preliminary Implementation & Research Roadmap

| Phase | Mission | Primary Objective | Key Deliverables & Exit Gate |
|---|---|---|---|
| **Phase 0** | **Mission 00 (Current)** | Research foundation, skill provisioning, environment audit, threat model, experimental design | 71 validated skills, `skills.lock.json`, 51-paper corpus, novelty/threat/experimental specs, feasibility checks |
| **Phase 1** | **Mission 01 (Completed)** | **Formal Policy Spec, Reference Engine & Toolchain Foundation** | Python reference engine (`cryptolens_ref`), Draft 2020-12 schemas, 100-test suite (`100%` stmt / `20/20` mutants), 55 papers, 48 pilot assets, Rust & WASM toolchains |
| **Phase 2** | **Mission 02: AXIOMA (Completed)** | **Native Cryptographic Provenance, Trust Policy & Adversarial Assurance** | `cryptolens-types/policy/provenance/fixtures` (`#![forbid(unsafe_code)]`), bounded JPEG/PNG ingestion, `c2pa 0.92.5` (`rust_native_crypto`) adapter, offline PKI trust policy (`trust-policy.v1`), 42-variant adversarial corpus, OS loopback offline canary, 18 differential parity tests, 30/30 Rust mutants killed, `wasm32` Chromium probe, `cargo audit`/`deny` disclosure |
| **Phase 3** | **Mission 03 (Planned)** | **Spatial Merkle Proofs, Passive Detector Calibration & Pre-Registered Cohort Evaluation** | Tile/chunk spatial integrity verification, calibrated passive & watermark adapters, `>= 150`-cluster empirical benchmark evaluating Hypotheses H1–H3 cleanly |
| **Phase 4** | **Mission 04 (Planned)** | **Browser Extension (MV3), Full WASM/WebGPU Workers & Paper Submission** | MV3 CSP-hardened Chrome extension, `wasm-opt -Oz` size budgets, WebGPU/WASM execution parity, final paper manuscript & reproducibility archive |
