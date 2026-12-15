# Mission 11 BASTION — GitHub Publication & CI Verification Report (`M11-T43`)

- **Repository:** `https://github.com/aaryx/CRYPTOLENS.git` (authenticated identity: `aaryx`)
- **Author Identity Preserved:** `Aaryan Singh <aaryansingh24082005@gmail.com>`
- **Pre-Mission Base Commit:** `4ef8b26e32e42c89cf9c969d5aa87ba5ba5216bc` (`Mission 10 PRISM`)
- **Final Mission 11 Code Tip SHA (`crates/`, `src/`, `web/`, `tests/`, `fuzz/`):** `2c86fd201d95f15e435de38f58217131998770c5`
- **Pushed Logical Commits on `main`:**
  1. `d030e44` — `fix(security): harden evidence bundles, detector v1.1 semantics, creator noclobber, and parser/model bounds`
  2. `b66e940` — `fix(extension): harden MV3 handoff, worker bounds, bundle export, and prune ORT footprint -49.9%`
  3. `3b98d79` — `test(bastion): add libFuzzer targets, proptest/hypothesis suites, endurance and 12-mutant gates`
  4. `1f4b556` — `docs(bastion): add macOS CI smoke, SPDX SBOM, 7 security diagrams and Mission 11 audit reports`
  5. `2c86fd2` — `fix(ci): deduplicate is_reparse_or_symlink cleanly for POSIX clippy`

## Verified GitHub Actions Runs on Final Code Tip (`2c86fd201d95f15e435de38f58217131998770c5`)

| Workflow | Run ID & URL | Outcome | Job Breakdown |
|---|---|---|---|
| **CI** | [`49471548731`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49471548731) | **PASS (`success`)** | `Build & Test (ubuntu-latest)`: `success`; `Build & Test (windows-latest)`: `success`; `macOS Build & Security Smoke (macos-latest)`: `success`; `WASM Build, Parity & Browser Security (Ubuntu)`: `success`; `Linux Rust Coverage (llvm-cov)`: `success` |
| **Fuzz (`9` targets)** | [`49471547706`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49471547706) | **PASS (`success`)** | `Bounded Linux libFuzzer Sweep` (`15s` nightly sweep across all 9 targets including `fuzz_evidence_bundle`, `fuzz_temporal_proof`, `fuzz_model_lock`) |
| **Reproducibility** | [`49471548611`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49471548611) | **PASS (`success`)** | Verified cleanly on final code tip |
| **Security** | [`49471548728`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49471548728) | **Partial / Honest Disclosure (`failure` on Cargo Audit only)** | `Repository Secret & Boundary Audit`: `success`; `Cargo Deny (Licenses, Bans, Sources)`: `success`; `Generate SPDX SBOM`: `success`; `Cargo Audit (Unsuppressed Advisories)`: `failure` due to intentionally unsuppressed upstream `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono`), `RUSTSEC-2024-0370` (`proc-macro-error`) |
