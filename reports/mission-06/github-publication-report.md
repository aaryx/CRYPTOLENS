# GitHub Publication & DevSecOps Verification Report (`M06-P01`–`M06-P05`, `M06-T18`)

**Repository:** `https://github.com/aaryx/CRYPTOLENS`  
**Authorized GitHub Account:** `aaryx` (`Aaryan Singh`, commit email `aaryansingh24082005@gmail.com`)  
**Remote URL Verified:** `https://github.com/aaryx/CRYPTOLENS.git`

---

## 1. Publication Commit Provenance (`origin/main`)

All commits preserve full prior history cleanly via non-destructive Git workflows (`git push --force` never used):

| Phase | Commit SHA | Commit URL | Scope Summary |
|---|---|---|---|
| **M06-P01** | `de013aa` | `https://github.com/aaryx/CRYPTOLENS/commit/de013aa` | Non-destructive merge of initial GitHub `Apache-2.0` `LICENSE` commit (`47538f7`) into M00–M05 history |
| **M06-P02** | `ced284a` | `https://github.com/aaryx/CRYPTOLENS/commit/ced284a` | Secret/weight/license publication audit + scratch-path redaction |
| **M06-P03** | `195dfa3` | `https://github.com/aaryx/CRYPTOLENS/commit/195dfa3` | Complete root `README.md`, `NOTICE`, `CITATION.cff`, `CONTRIBUTING.md`, `CHANGELOG.md`, `AGENTS.md`, `SECURITY.md` |
| **M06-P04–P05** | `6a6f797` .. `a8ded07` | `https://github.com/aaryx/CRYPTOLENS/commit/a8ded07` | SHA-pinned CI/Security/Fuzz/Reproducibility workflows + cross-platform parity |
| **M06 Phase B** | `82c1a4f` .. `f15891f` | `https://github.com/aaryx/CRYPTOLENS/commit/f15891f` | Belnap v2 fusion, dependency DAG, orchestrator, calibration audit, 66-scenario casebook, ablations, 722 tests, frozen M07 protocol, M06 reports |
| **M06 CI Hardening** | `60b1a38`, `d685f8a`, `03d7fe2` | `https://github.com/aaryx/CRYPTOLENS/commit/03d7fe2` | ASCII POSIX path sort for `sha256_dir_lf`, `pyproject.toml` test root, POSIX CWE-22 drive-letter & backslash traversal checks, CI external ONNX skip |

---

## 2. Remote GitHub Actions Verification (`03d7fe2` & `f15891f`)

| Workflow | Run ID & URL | Jobs & Exact Observed Status | Disclosed Notes / Skips |
|---|---|---|---|
| **CI** (`ci.yml`) | [`48822796403`](https://github.com/aaryx/CRYPTOLENS/actions/runs/48822796403) | **`✓ Build & Test (ubuntu-latest)`** (`4m53s`), **`✓ Build & Test (windows-latest)`** (`11m44s`), **`✓ Linux Rust Coverage (llvm-cov)`** (`3m11s`) | `216/216` Rust tests passed; `71/71` skills lock & routing passed; Python CI ran **`483 passed, 23 skipped`** (`23` external `.onnx` model tests explicitly skipped when weights absent from Git); Rust coverage `76.79%` lines |
| **Reproducibility** (`reproducibility.yml`) | [`48822796548`](https://github.com/aaryx/CRYPTOLENS/actions/runs/48822796548) | **`✓ Deterministic Corpus, Model Lock & Doc Link Verification`** (`7s`) | Deterministic pilot assets & lockfiles verified |
| **Fuzz** (`fuzz.yml`) | [`48816579460`](https://github.com/aaryx/CRYPTOLENS/actions/runs/48816579460) | **`✓ Bounded Linux libFuzzer Sweep`** (`7m6s`) | All 5 libFuzzer targets including expanded `fuzz_reconcile.rs` (`reconcile` + `reconcile_v2`) passed cleanly on nightly Rust |
| **Security** (`security.yml`) | [`48822796477`](https://github.com/aaryx/CRYPTOLENS/actions/runs/48822796477) | **`✓ Cargo Deny`** (`2m13s`), **`✓ Repository Secret & Boundary Audit`** (`8s`), **`✓ Generate SPDX SBOM`** (`11s`); **`✗ Cargo Audit`** (`2m41s`) | `Cargo Audit` failed intentionally because `RUSTSEC-2023-0071` (`rsa 0.9.10` via transitive `c2pa`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` are kept unsuppressed per Rule 4 & M06 policy |

---

## 3. Local Complete Suite With External Provisioned ONNX Models (`03d7fe2`)

When local external ONNX artifacts (`TrustMark Q`, `SAFIRE`, `TruFor research-only`) are present on disk cleanly offline:
- **Rust Workspace:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (`216 passed, 0 failed`), `cargo deny check licenses bans sources` (`bans ok, licenses ok, sources ok`).
- **Python Reference Engine + Differential Parity:** `506 passed, 0 skipped, 0 failed` (`92%` combined statement + branch coverage across `3,585` statements and `1,330` branches).
- **Combined Automated Suite:** **`722` passing tests** (`+139` net new automated tests vs Mission 05's `583`).
- **Security Mutation Campaign (`M06`):** **`32/32` killed (`100.0%`)**.
