# ADR-006 — PRISM Product Integration (`v0.3.0-preview`)

- **Status:** Accepted (`Mission 10 PRISM`)
- **Date:** 2026-12-14
- **Scope:** Shared application API (`cryptolens-engine`), native CLI (`cryptolens`), unified Draft 2020-12 audit/bundle contracts, Manifest V3 browser extension + workspace, non-custodial local creator signing, and offline governance.

## 1. Context & Problem Statement

After Mission 09 (`CHRONOS`), CRYPTOLENS possessed validated Rust core libraries (`cryptolens-types`, `cryptolens-spatial`, `cryptolens-policy`, `cryptolens-video`, `cryptolens-provenance`), a `wasm32-unknown-unknown` browser probe, a TypeScript worker harness, and a comprehensive Python reference engine (`src/cryptolens_ref/`) with `830` tests, but user workflows remained split across research scripts (`cryptolens-fixtures`) and an experimental standalone page (`web/`).

Mission 10 requires unifying CRYPTOLENS into a clean, privacy-preserving, installable research-preview product without fragmenting core verification or violating epistemic boundaries.

## 2. Decisions

1. **Shared Rust Engine Layer (`crates/cryptolens-engine`)**:
   - Introduces `#![forbid(unsafe_code)]`, `publish = false` library APIs covering bounded inspection, verification with `VerifyOptions` / `CancellationToken` / `ProgressSink`, capability discovery, model lock verification/provisioning, redacted HTML/CSV/JSON export, verifiable evidence bundles (`verify_evidence_bundle`), and non-custodial local creator signing.
2. **Dedicated User-Facing CLI (`crates/cryptolens-cli` -> `cryptolens`)**:
   - Exposes `inspect`, `verify`, `batch`, `capabilities`, `models`, `creator`, `report`, and `doctor` via `clap 4.6.10`.
   - Leaves `cryptolens-fixtures` strictly internal for research oracle harnesses so unsupported research toggles are never surfaced as production commands.
   - Enforces deterministic exit codes (`0` clean/inconclusive, `2` bad args, `3` unsupported format, `4` IO/missing/bundle mismatch, `5` bounded resource cap, `6` `--fail-on-integrity-violation`).
3. **Unified Draft 2020-12 Report & Evidence Bundle Contracts**:
   - `schemas/audit-report.v1.schema.json` (`cryptolens.audit_report.v1`) cleanly separates `cryptographic_provenance`, `proactive_watermarks` (`advisory_only: true`), `spatial_forensics` (`overlay_calibrated_probabilities: false`), `temporal_forensics` (`calibrated_video_score: null` and `unexamined_intervals`), and tiered `warning_tiers`.
   - `schemas/evidence-bundle.v1.schema.json` (`cryptolens.evidence_bundle.v1`) sets `media_retained: false` (`const`) and allows optional `REPORT_INTEGRITY_ONLY` ES256 attestation over the bundle metadata + report digest.
4. **Minimal-Permission Manifest V3 Extension (`web/extension/`)**:
   - Permissions restricted strictly to `["activeTab", "contextMenus", "storage"]` with **zero** `host_permissions`, **zero** `<all_urls>`, **zero** `content_scripts`, and strict MV3 CSP (`script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; connect-src 'self'`).
   - Reuses the exact `web/index.html` + `styles.css` workspace and compiled TypeScript worker (`worker.ts`) via `web/extension-dist/workspace.html` (avoiding forked UIs), and gates right-click webpage handoff behind explicit non-auto-fetching inspection (`sourceVerifiedOffline: false`).
5. **Non-Custodial Creator Pipeline (Python TrustMark Q + Native CLI Signer)**:
   - Watermark embedding runs **before** C2PA signing so the creator signature cryptographically commits over the watermarked pixel stream and optional `WatermarkDeclaration` + spatial Merkle bundle.
   - Supports password-protected PKCS#8 PEM via `--passphrase-env` / `--passphrase-stdin` using `zeroize::Zeroizing` buffers and atomic temp-file writes that never overwrite source files.

## 3. Consequences & Honest Limitations

- **Zero Scalar Score & Epistemic Hygiene**: All three surfaces (`cryptolens-cli`, Chrome Extension `audit_adapter.ts`, and `cryptolens_ref.product`) enforce `calibrated_video_score: null` and zero red-green fraud percentages.
- **Unresolved Upstream Advisories**: `RUSTSEC-2023-0071` (`rsa 0.9.10` via `c2pa`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` remain documented and unsuppressed in `deny.toml` and CI.
- **Browser Hardware Accel**: CPU WASM SIMD executes verified C2PA/spatial/WebCodecs workflows offline; discrete hardware WebGPU execution remains unverified (`BLOCKED / NOT_VERIFIED`).
