# CRYPTOLENS Preliminary Implementation & Research Roadmap

| Phase | Mission | Primary Objective | Key Deliverables & Exit Gate |
|---|---|---|---|
| **Phase 0** | **Mission 00 (Current)** | Research foundation, skill provisioning, environment audit, threat model, experimental design | 71 validated skills, `skills.lock.json`, 51-paper corpus, novelty/threat/experimental specs, feasibility checks |
| **Phase 1** | **Mission 01** | **Toolchain Provisioning, Formal Policy Spec & Authorized Feasibility Harness** | Repair WSL2/install Rust + MSVC + `c2patool`; formalize the Typed Conflict-Aware Evidence-Reconciliation Policy (Candidate A) mathematically; build Python/Rust test-fixture generator + small authorized cohort (`C1/C2/C3`) & Integrity Clash prototype |
| **Phase 2** | **Mission 02** | **Empirical Benchmark & Hypothesis Testing (H1₁–H1₃)** | Execute pre-registered ablation benchmark (Provenance-only vs. Passive-only vs. Watermark-only vs. Linear Average vs. Typed Policy), measure MVR, AURC, ECE, latency, and publish reproducible raw results (including negative results) |
| **Phase 3** | **Mission 03** | **Hardened Rust Core Engine & Fuzzing** | Implement memory-safe Rust core (`c2pa` parser bounds, PKI offline policy, spatial verifier, policy engine, JCS receipt generator) + `cargo-fuzz` / Wycheproof / property tests in WSL2/Linux |
| **Phase 4** | **Mission 04** | **ONNX/WASM/MV3 Local-First Adapters & Paper Manuscript** | Build native CLI + Chrome MV3 WASM/WebGPU adapter with empirical native/browser parity and zero-network verification; draft peer-reviewed scientific manuscript + reproducibility artifact package |
