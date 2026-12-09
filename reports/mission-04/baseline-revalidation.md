# CRYPTOLENS Mission 04 — Independent Baseline Revalidation (`M04-T01`)

**Primary Skills:** `audit-context-building`, `differential-review`, `verification-before-completion`  
**Supporting Skills:** `gravitas-highstakes`, `supply-chain-risk-auditor`

## 1. Automated Gate Re-Execution (Pre-M04 Baseline)

| Gate / Tool | Result | Notes & Verified Measurements |
|---|---|---|
| Local Git State | Clean on `main` (`6258442`, `8235213`, `2b40702`) | `git checkout -- crates/` cleared Windows autocrlf stat noise cleanly; `skills.lock.json` timestamps untouched (`git checkout -- skills.lock.json`) |
| Central Skill Library (`D:\Project\Skills`) | `31` directories intact | Untouched by workspace tooling |
| Skill Integrity (`scripts/validate_skills.py`) | **`71/71` PASS** (`0` failed, `1` warning) | Pre-existing relative doc-link warnings in `writing-skills/SKILL.md` |
| Skill Routing (`scripts/test_skill_activation.py`) | **`12/12` PASS** | All routing checks verified |
| Gravitas Doctor (`doctor.py`) | `gravitas_core_detected: true` | `canonical_skill_sha256: 88a85aeccbd02ac996c45f0e1918b10e1207142f11e120d88a3ab1d0c2b0ead0` |
| Python Suite & Coverage (`pytest tests -q --cov=cryptolens_ref`) | **`171` passed (`0` failed)** | `747` stmts, `32` missed (`96%` stmts); `100%` stmts/branches across all 8 core `cryptolens_ref` policy/evidence modules; `89%` stmt / `85%` combined on `spatial.py` |
| Rust Format & Strict Clippy | `cargo fmt --all --check` exit `0`; `clippy --workspace --all-targets -- -D warnings` exit `0` | All 5 crates (`#![forbid(unsafe_code)]`) |
| Rust Workspace Tests (`cargo test --workspace -q`) | **`158` passed (`0` failed, `0` ignored)** | Combined project baseline = **`329` passing tests** |
| Dependency Advisories (`cargo audit`, `cargo deny check`) | `licenses ok`, `sources ok`; `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono`), `RUSTSEC-2024-0370` (`proc-macro-error`) | Retained un-suppressed (`ignore = []` in `deny.toml`). `RUSTSEC-2023-0071` remains non-exploitable for signing (`SigningAlg::Es256`-only) and inherits public-key RSA verify exposure |

## 2. Environment & ML/ONNX Readiness Inspection

- **Free Storage:** `D:\` **`164.36 GB` free**, `C:\` **`15.10 GB` free** (`C:` tight; avoids multi-GB PyTorch/CUDA weights cleanly).
- **Pre-installed `.venv` (Python `3.14.3`):** Already includes **`onnx==1.23.2`**, **`onnxruntime==1.32.0`**, **`opencv-python-headless==5.1.0.95`**, **`scikit-image==0.26.0`**, **`numpy==2.5.5`**, **`pillow==13.0.0`**, **`c2pa-python==0.39.1`**, **`jsonschema==4.26.0`**, **`cryptography==51.0.1`**.
- **Security Implication:** Selecting ONNX Runtime (`onnxruntime 1.32.0`) over `.ckpt`/PyTorch checkpoints eliminates `CWE-502` pickle deserialization risk and avoids installing multi-GB CUDA toolchains on constrained storage.
- **Platform Limits Preserved:** Broken `WSL2 Debian` distribution remained untouched; `cargo-fuzz` + `cargo-llvm-cov` remain Linux CI gates.

## 3. Cryptographic & Provenance Guarantee Audit for M04 Watermark Integration

1. **Spatial Binding Order (`spatial_c2pa.rs` & `M04-T09`):** Canonical pixel hashing (`sha256_prefixed(&canonical.pixels)`) and spatial commitments MUST execute strictly **after** watermark embedding + pixel finalization and **before** final C2PA signing (`c2pa.hash.data` exclusion boundary). Modifying pixels post-signing invalidates `c2pa.asset_binding`.
2. **Evidence & Error Precedence (`reconcile.rs` & `reconciliation.py`):** Integrating watermark evidence MUST preserve `ANALYSIS_FAILED` > `UNSUPPORTED_ASSET` > `INVALID_PROVENANCE` > `SPATIAL_INTEGRITY_VIOLATION` > `CONFLICTING_EVIDENCE`, keeping `CF-01` (`c2pa human vs ai watermark`) and `CF-02` (`crypto broken vs clean/watermark hint`) intact.
3. **Parent Ingredient History (`ADV-29`):** Ancestor failures recorded in `c2pa.ingredient_history_validation` stay visible in `decision_trace` without falsifying active outer asset integrity; soft-binding recovery MUST verify both historical reference trust and current candidate hard/spatial bindings separately.
