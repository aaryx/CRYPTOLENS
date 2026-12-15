# Mission 11 BASTION — P0 Defect Investigation & Remediation Report (`M11-T04`–`M11-T08`)

**Date (UTC):** 2026-12-15  
**Scope:** Reusable verification engine (`crates/cryptolens-engine`), native CLI (`crates/cryptolens-cli`), Python product bridge (`src/cryptolens_ref/product/`), and MV3 audit adapter (`web/src/`).  
**Methodology:** `test-driven-development` + `sharp-edges` + `differential-review` (`bastion_p0_tdd.rs` reproduced all failures in TDD RED state before implementation).

---

## 1. Confirmed P0 Defects Reproduced Before Remediation

| Defect ID | Severity | Affected Files | Reproduction Finding (Pre-Fix) | Remediation Applied | Regression Evidence |
|---|---|---|---|---|---|
| **BASTION-P0-01** | **CRITICAL** | `crates/cryptolens-engine/src/report.rs`, `crates/cryptolens-cli/src/main.rs` | `verify_evidence_bundle` with `artifacts: []` returned `all_artifact_hashes_valid = true`, `report_digest_valid = false`, and `cryptolens report verify-bundle` exited `0`. | Enforced fail-closed bundle structure (`!artifacts.is_empty()`, mandatory `audit_report.json` + `audit_report.html` roles, `source_media` binding, `integrity_mode` consistency, canonical `report_digest_valid`, and `!policy_satisfied` exit code `4`). | `p0_empty_and_incomplete_evidence_bundles_must_fail_closed`, `cli_exit_codes_distinguish_args_unsupported_io_and_inconclusive` |
| **BASTION-P0-02** | **HIGH** | `crates/cryptolens-engine/src/report.rs` | Untrusted artifact names like `CON.json`, `note.txt:ads`, `C:relative.txt`, and `AUDIT_REPORT.JSON` (case collision) were accepted into bundle I/O. | Added `validate_bundle_rel_path`, `read_confined_regular_file`, `write_confined_exclusive`, symlink/reparse checks, bidi/control char blocking, and case-insensitive uniqueness checks. | `p0_bundle_paths_reject_ads_reserved_names_and_case_collisions`, `proptest_bundle_path_confinement_rejects_*` |
| **BASTION-P0-03** | **HIGH** | `crates/cryptolens-engine/src/verify.rs`, `schemas/audit-report.v1.1.schema.json`, Python/TS adapters | Unexecuted TrustMark Q decoder & unrequested spatial proof reported `"missing"`; unexecuted native video reported `"inconclusive"` + `frame_coverage_ratio = 0.0`. | Introduced Draft 2020-12 `cryptolens.audit_report.v1.1` with explicit `executed: bool` + unambiguous 10-state detector status enum across Rust, Python, and TypeScript. | `p0_detector_execution_statuses_never_conflate_unexecuted_with_missing`, `test_v11_detector_semantics_and_schema_reject_ambiguous_states` |
| **BASTION-P0-04** | **HIGH** | `crates/cryptolens-engine/src/creator.rs` | Creator signing wrote `.cryptolens.tmp`, only guarded via `canonicalize(output_path)`, and finalized media before receipt bundle creation. | Enforced `symlink_metadata(output_path).is_ok()` refusal (including hard-link aliases), CSPRNG+PID `create_new` staging (`TempFileGuard`), receipt-first commit, and `hard_link` noclobber finalize. | `p0_creator_workflow_refuses_existing_destination_and_hardlink_alias` |

## 2. Verification Summary

- All 6 P0 regression tests (`bastion_p0_tdd.rs`) pass cleanly after final edits.
- P0-01 (`M11-MUT-01` & `M11-MUT-02`), P0-02 (`M11-MUT-03`), P0-03 (`M11-MUT-05`), and P0-04 (`M11-MUT-06`) were additionally verified via live mutation killing (`12/12` killed).
