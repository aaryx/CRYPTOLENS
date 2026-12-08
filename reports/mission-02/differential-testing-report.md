# CRYPTOLENS Mission 02 — Rust & Python Differential Testing Report (`M02-T11`)

**Primary Skills:** `differential-review`, `property-based-testing`, `test-driven-development`, `cryptolens-reproducibility`  
**Test Suite:** [test_rust_python_differential.py](../../tests/differential/test_rust_python_differential.py) (`18 / 18` PASS)

## 1. Differential Verification Scope

| Comparison Axis | Cases Executed | Parity Result |
|---|---|---|
| Typed reconciliation core (`reconcile`) across `D01..D16` (missing provenance, trusted w/ revocation vs offline unchecked, untrusted signer, revoked signer, expired cert, `CF-01`..`CF-04`, `CF-06` conflicts, `ROOT_ONLY` violations, unsupported alg, malformed manifest, remote unavailable, operational failure) | `16` parameterized differential cases | **100% EXACT MATCH** across `report_id`, `axes`, `summary_labels`, `primary_summary`, `conflicts`, `abstention`, and `limitations`. |
| Permutation invariance (`Hypothesis` 20 arbitrary 4-record permutations fed simultaneously into Rust `cryptolens-fixtures reconcile-json` & Python `reconcile`) | `20` cross-language permutations | **100% EXACT MATCH** (`report_id`, `axes`, `primary_summary`). |
| Live native C2PA output (`cryptolens-fixtures verify`) schema conformance against Python Draft 2020-12 validator (`verification-report.v1.schema.json`) | `3` real C2PA fixtures (`01_unsigned`, `05_modified_signed`, `09_valid_sig_untrusted_signer`) | **100% VALID** under `jsonschema` Draft 2020-12. |

## 2. Semantic Audit & Schema Reconciliation Notes

- Both `cryptolens-policy` (Rust) and `cryptolens_ref` (Python) sort `EvidenceRecord` collections deterministically by `evidence_id`, map `BTreeMap` / sorted keys cleanly, reject `NaN`/`Inf`, forbid `network_egress_allowed = true` under `offline_strict`, and compute identical truncated SHA-256 `report_id` identifiers (`rep-<16hex>`).
- Audit discrepancy resolved directly in Rust + Python design: C2PA `29_corrupted_parent_manifest.jpg` exposed that deprecated `Ingredient::validation_status()` missed v2 parent failures (`ing.validation_results()`). Both `graph.rs` and `c2pa_adapter.rs` were updated to extract v2 ingredient failures and delta checks cleanly without invalidating valid outer byte bindings.
