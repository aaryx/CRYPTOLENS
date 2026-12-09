# CRYPTOLENS Mission 03 — Baseline Revalidation Report (`M03-T01`)

**Skills Applied:** `audit-context-building`, `differential-review`, `verification-before-completion`, `gravitas-highstakes`  
**Verification Date:** 2026-12-09T08:54Z (`WIN11 / PowerShell 5.1 / Ryzen 5 5600H`)

## 1. Mission 02 Baseline Reproduction Matrix

| Check / Suite | M02 Reported Baseline | M03 Revalidation Observed | Delta / Remediation Applied | Status |
|---|---|---|---|---|
| **Skill Integrity (`scripts/validate_skills.py`)** | `71/71` PASS (`1` warning) | `71/71` PASS, `0` failed, `1` warning (`writing-skills/SKILL.md` broken relative refs) | None (`skills.lock.json` timestamp churn reverted) | **VERIFIED** |
| **Skill Activation (`scripts/test_skill_activation.py`)** | `12/12` PASS | `12/12` PASS (`all_passed: true`) | None | **VERIFIED** |
| **Gravitas Diagnostics (`doctor.py`)** | Core detected (`88a85aec...`) | `gravitas_core_detected: true` (`88a85aeccbd02ac996c45f0e1918b10e1207142f11e120d88a3ab1d0c2b0ead0`); `agy` CLI absent | None | **VERIFIED** |
| **Central Skills Library (`D:\Project\Skills`)** | `31` dirs untouched | `31` directories untouched | Preserved | **VERIFIED** |
| **Python Suite (`pytest tests`)** | `121 passed`, `442/442` stmts, `214/216` branches (`99%`) | **`122 passed in 3.24s`**, **`444/444` stmts (`100%`)**, **`216/216` branches (`100%`)** | Closed `43->45` & `226->229` branch gaps in [reconciliation.py](../../src/cryptolens_ref/reconciliation.py) | **IMPROVED (100% BRANCH)** |
| **Rust Workspace (`cargo test --workspace`)** | `86 passed`, `0` failed | **`86 passed`**, `0` failed (`43 + 14 + 10 + 7 + 5 + 4 + 3`) | Tightened historical failure trace assertion | **VERIFIED** |
| **Formatting & Strict Clippy** | `cargo fmt` & `clippy -D warnings` exit `0` | Exit `0` across all crates & targets (`#![forbid(unsafe_code)]`) | None | **VERIFIED** |

## 2. Structural Inspection Findings & Remediations

1. **Parent-Ingredient Historical Failure Surfacing (`ADV-29` Follow-Up)**:
   - *Inspection*: Verified [c2pa_adapter.rs](../../crates/cryptolens-provenance/src/c2pa_adapter.rs) (`c2pa-ingredient-history-failure`, `EvidenceClass::SignerAssertion`, `VerificationStatus::Invalid`), [graph.rs](../../crates/cryptolens-provenance/src/graph.rs) (`Ingredient::validation_results()` & `ingredient_deltas()`), and `reconcile`.
   - *Gap identified*: While `c2pa_adapter.rs` already emitted an explicit `EvidenceRecord` (`c2pa-ingredient-history-failure`) and kept outer active signature validity distinct (`VERIFIED_PROVENANCE` when active claim & binding pass), the standalone reconciler in both [reconcile.rs](../../crates/cryptolens-policy/src/reconcile.rs) and [reconciliation.py](../../src/cryptolens_ref/reconciliation.py) did not emit a dedicated machine-readable trace entry noting that `c2pa.ingredient_history_validation` had failed independently on an ancestor node.
   - *Remediation*: Added explicit `has_historical_ingredient_failure` detection to both Rust and Python `reconcile` implementations emitting a canonical `decision_trace` record (`"Recorded historical ancestor ingredient validation failure (c2pa.ingredient_history_validation); active asset signature evaluated independently."`) without falsifying the current derivative's outer signature status, verified by `adversarial_assurance.rs::corrupted_ingredient_history_failure_is_surfaced_without_silently_hiding_behind_outer_sig` and `test_reconciliation_policy.py::test_uncalibrated_watermark_and_historical_ingredient_failure_trace`.
2. **Python Branch Coverage Gap Closure (`BA-01` -> `216/216`, `100%`)**:
   - *Gap `226->229`*: Removed the unreachable `if "INSUFFICIENT_EVIDENCE" not in labels:` guard inside `reconciliation.py` (since `INSUFFICIENT_EVIDENCE` is never appended earlier in `reconcile()`).
   - *Gap `43->45`*: Added `test_uncalibrated_watermark_and_historical_ingredient_failure_trace` verifying valid watermark handling when `empirical_fpr` is absent while preserving matching Rust `is_none_or` parity.
