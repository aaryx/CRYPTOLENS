# CRYPTOLENS Mission 02 Brief — Rust/WASM Core, Container Security & Full Benchmark Execution

**Prerequisite Mission:** Mission 01 (`COMPLETE` — schemas, reconciliation engine, power target `>=150` clusters/cohort, real C2PA/spatial baselines verified).  
**Mandate:** Build the Rust/WASM verification core, pure-Rust bounded media parsers, Linux/WSL2 fuzzing harness, calibrated neural adapters (isolated by license), and execute the preregistered benchmark (`research/methodology/benchmark-preregistration.md`).

## Proposed Work Packages & Explicit Skill Mappings

| Task ID | Work Package | Required Primary Skills (`SKILL.md`) | Supporting Skills | Key Deliverables |
|---|---|---|---|---|
| `M02-T01` | Rust Core Workspace (`cryptolens-core`, `cryptolens-wasm`, parity with `cryptolens_ref`) | `rust-best-practices`, `cryptolens-applied-cryptography`, `test-driven-development` | `property-based-testing`, `sharp-edges` | `Cargo.toml` workspace, Rust evidence/policy/reconciliation crate matching `schemas/*.v1.schema.json` + golden JSON parity tests against `cryptolens_ref`. |
| `M02-T02` | Bounded Rust Media Parsers (`JPEG` APP/SOF, `PNG` IHDR/`zTXt`, `BMFF`) & Supply-Chain Audit | `cryptolens-media-parser-security`, `rust-review`, `supply-chain-risk-auditor` | `sharp-edges`, `constant-time-analysis` | Bounded zero-unsafe parser wrappers; clean `cargo audit` and `cargo deny` policies (`Apache-2.0`/`MIT`). |
| `M02-T03` | Linux/WSL2 Provisioning & `cargo-fuzz` / ASan / Mutation Campaigns | `cargo-fuzz`, `harness-writing`, `address-sanitizer`, `coverage-analysis` | `mutation-testing`, `systematic-debugging` | Working Linux/WSL2 fuzz targets (`jpeg`, `png`, `bmff`, `reconcile`), crash-free corpus coverage report, `cargo-mutants` pass. |
| `M02-T04` | Real C2PA (`c2pa-rs`) + Spatial Merkle Integration in Rust/WASM | `cryptolens-c2pa-provenance`, `cryptolens-pki-trust-policy`, `cryptolens-spatial-integrity`, `cryptolens-wasm-webgpu` | `cryptolens-privacy-engineering` | Signed bundle & spatial leaf verification inside Rust CLI and `wasm-pack` browser worker with explicit `TRUSTED_OFFLINE_UNCHECKED` parity. |
| `M02-T05` | Calibrated Passive & Watermark Research Adapters (`ONNX Runtime`) | `cryptolens-onnx-inference`, `cryptolens-model-governance`, `cryptolens-tamper-localization`, `cryptolens-watermarking`, `cryptolens-image-forensics` | `cryptolens-reproducibility` | License-segregated evaluation harness (`dev`-fold calibration, SHA-256 pinned weights, `ECE` + selective `AURC` baselines). |
| `M02-T06` | Full Preregistered Cohort Corpus (`>= 150` Sources/Cohort) & Adversarial Evaluation | `cryptolens-dataset-governance`, `cryptolens-adversarial-testing`, `experimental-design`, `statistical-analysis` | `cryptolens-research-integrity` | `C1`/`C2`/`C3` cluster-split benchmark execution, Holm-Bonferroni paired tests, negative & conflicting results preserved. |
| `M02-T07` | Evidence Integrity, Audit & Scientific Manuscript Section Drafts | `scientific-writing`, `scientific-visualization`, `peer-review`, `verification-before-completion` | `gravitas-highstakes` | Publication figures, full empirical validation report, and Mission 02 closure report. |

## Hard Gate Rules Entering Mission 02

1. **Freeze `PolicyConfig` and `dev`-calibrated thresholds BEFORE running held-out `eval` splits.**
2. **Never commit Apache-2.0/MIT bundles containing Non-Commercial Research-Only model weights (`TruFor`).**
3. **Require zero `cargo audit` advisories and zero unresolved ASan/fuzz crashes before claiming parser readiness (`Rule 17`, `Rule 19`).**
