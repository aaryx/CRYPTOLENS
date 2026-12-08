# Proposed Mission 01 Brief (Not Executed)

## 1. Mission Identity
- **Mission Identifier**: `Mission 01`
- **Title**: Toolchain Completion, Formal Evidence-Reconciliation Policy Specification, and Authorized Cohort Prototype
- **Lead Researcher**: Aaryan Singh
- **Status**: **PROPOSED ONLY — DO NOT EXECUTE WITHOUT USER AUTHORIZATION**

## 2. Mandatory Startup Skills (per `skills/SKILL_ROUTING.md`)
- `cryptolens-applied-cryptography`
- `cryptolens-c2pa-provenance`
- `cryptolens-pki-trust-policy`
- `cryptolens-evidence-fusion`
- `cryptolens-evidence-reporting`
- `cryptolens-adversarial-testing`
- `cryptolens-reproducibility`
- `experimental-design`, `statistical-power`
- `rust-best-practices`, `verification-before-completion`

## 3. Prerequisites to Resolve at Start of Mission 01
1. User-authorized installation of Visual Studio C++ Build Tools (`cl.exe`), `rustup` (`rustc`/`cargo`/`wasm32-unknown-unknown`), and `c2patool`.
2. Repair/reinstall clean WSL2 Linux distro (`Debian` or `Ubuntu`) for `cargo-fuzz` support.

## 4. Scoped Mission 01 Objectives
1. **Formal Policy Specification (Candidate A)**: Write the formal mathematical & state-machine specification of the 4-modality Typed Conflict-Aware Evidence-Reconciliation Policy (including offline PKI degradation states, `Integrity Clash` rules, and selective abstention criteria) plus JSON Schema for CRYPTOLENS Evidence Receipts (`RFC 8785` canonicalized).
2. **A Priori Power & Cohort Sizing**: Run `statistical-power` calculations to fix exact minimum sample counts per cohort (`C1`, `C2`, `C3`) and perturbation (`T0`–`T10`) prior to collecting benchmark measurements.
3. **Authorized Benchmark Fixture Generator**: Build deterministic Python/Rust generators creating authorized clean images, test-key C2PA manifests (`*.test`), `Integrity Clash` cases, benign transforms (`T1`–`T3`), and `T10` malformed parser probes.
4. **Rust/C2PA & ONNX Baseline Feasibility**: Re-run `FC-01`..`FC-03` & `FC-05` after toolchain provisioning to verify `c2pa-rs` + `c2patool` parsing and `wasm32` compilation.

## 5. Explicit Exclusions for Mission 01
- No neural network training, no public package/crate publishing, no Chrome Web Store submission, and no bundling of non-commercial model weights (`TruFor`) into OSS deliverables.
