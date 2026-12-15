# CRYPTOLENS — Final BASTION Security Disposition Ledger (`M12-T26`)

- **Skills Applied:** `audit-context-building`, `gravitas-highstakes`, `verification-before-completion`
- **Source Ledger:** [`reports/mission-11/security-findings-register.json`](../mission-11/security-findings-register.json), [`p0-remediation-report.md`](../mission-11/p0-remediation-report.md), [`verification-evidence.json`](../mission-11/verification-evidence.json).

## 1. Final Disposition of All 13 Audited BASTION Findings (`BASTION-F01`–`F13`)

| Finding ID | Severity | Component | Final Mission 12 Disposition | Supporting Test / Evidence |
|---|---|---|---|---|
| **`BASTION-F01` / `F02`** | `P0_CRITICAL` / `HIGH` | `cryptolens-engine/src/report.rs`, `cryptolens-cli` | **`CLOSED_VERIFIED`** — Empty `artifacts[]` rejected; mandatory `audit_report.json`/`.html`, canonical digest, integrity mode enforced | `p0_empty_and_incomplete_evidence_bundles_must_fail_closed`, `cli_acceptance_tdd.rs` |
| **`BASTION-F03`** | `P0_HIGH` | `cryptolens-engine/src/report.rs` | **`CLOSED_VERIFIED`** — ADS (`:`), UNC, drive prefixes, reserved DOS names, case collisions, bidi, and symlink/reparse blocked fail-closed | `p0_bundle_paths_reject_ads_reserved_names_and_case_collisions`, `bastion_properties.rs` (`5/5`) |
| **`BASTION-F04`** | `P0_HIGH` | `cryptolens-engine/src/verify.rs`, `schemas/audit-report.v1.1.schema.json` | **`CLOSED_VERIFIED`** — `v1.1` explicit `executed: bool` + 10-state detector enum across Rust/Py/TS | `p0_detector_execution_statuses_never_conflate_unexecuted_with_missing`, `test_m11_*` |
| **`BASTION-F05`** | `P0_HIGH` | `cryptolens-engine/src/verify.rs` | **`CLOSED_VERIFIED`** — Container-only native video path explicitly labels `frame_coverage_ratio = 0.0` & unexecuted temporal status | `p0_detector_execution_statuses_*`, differential parity `6/6` |
| **`BASTION-F06`** | `P0_HIGH` | `crates/cryptolens-engine/src/creator.rs` | **`CLOSED_VERIFIED`** — CSPRNG+PID temp staging (`create_new`), receipt-first commit, hardlink/symlink noclobber | `p0_creator_workflow_refuses_existing_destination_and_hardlink_alias` |
| **`BASTION-F07`** | `P1_MEDIUM` | `crates/cryptolens-engine/src/report.rs` | **`CLOSED_VERIFIED`** — Explicit `--require-signature --expected-signer <SPKI>` fail-closed verification | `p0_bundle_verify_policy_enforces_signature_integrity_mode_and_signer_pinning` |
| **`BASTION-F08`** | `P1_MEDIUM` | `Cargo.lock` (`c2pa -> c2pa_raw_crypto -> rsa 0.9.10`, `chrono 0.4.45`, `proc-macro-error 1.0.4`) | **`MITIGATED_UNFIXED_UPSTREAM`** — CRYPTOLENS avoids RSA decryption (`ES256` only); advisories **intentionally unsuppressed**; blocks CWS/commercial sign-off | `reports/mission-12/rustsec-final-assessment.md` |
| **`BASTION-F09`** | `P1_MEDIUM` | `crates/cryptolens-engine/src/creator.rs` | **`CLOSED_PARTIAL_UX_LIMIT`** — Key/cert SPKI match & byte caps enforced; interactive hidden TTY/OS keychain passphrase remains `HORIZON-02` future UX (`--passphrase-env` active) | `creator_credential_redacts_debug_and_rejects_self_overwrite` |
| **`BASTION-F10`** | `P1_MEDIUM` | `cryptolens-video/src/bmff.rs`, `video/decoder.py` | **`CLOSED_VERIFIED`** — `stsz`/`stsc` bounds, nesting limit `<=16`, `--` separator, `LC_ALL=C`, symlink/URI block (`M12` `nested_moov_1000.mp4` + `BigBuckBunny` rejected in `E1`) | `video_bmff_and_temporal_tests.rs`, `fuzz_bmff_parser` |
| **`BASTION-F11`** | `P1_MEDIUM` | `web/src/{extension_background,extension_popup,main}.ts` | **`CLOSED_VERIFIED`** — SVG `data:` URIs rejected, payload bounds enforced, immediate session disposal, `0` external Chrome requests | `run_ts_security_tests.mjs` (`5/5`), `run_mv3_extension_e2e.mjs` |
| **`BASTION-F12`** | `P1_MEDIUM` | `crates/cryptolens-engine/src/models.rs` | **`CLOSED_VERIFIED`** — Symlink refusal, byte limits, atomic CSPRNG temp staging, SHA-256 verification before ONNX load | `test_m11_*`, `fuzz_model_lock` |
| **`BASTION-F13`** | `P2_LOW` | `web/scripts/prepare_assets.mjs` | **`CLOSED_VERIFIED`** — Pruned unused asyncify/unminified ORT WASM builds (**`-49.90%`** unpacked: `101.4 MB -> 50.8 MB`) | `npm --prefix web run audit:extension` (`22` files) |
