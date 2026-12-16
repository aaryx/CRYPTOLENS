# CRYPTOLENS — External Third-Party Audit Handoff Package (`M12-T28`)

- **Purpose:** Concise trust-boundary & verification dossier for independent cryptographic, Rust, and browser-extension security auditors prior to any Chrome Web Store listing or public `v1.0` commercial release (`Rule 19`, `HORIZON-05`).
- **Explicit Disclaimer:** Internal reviews (`BASTION` `M11-T40` and `ATLAS` self-audits) are **NOT** substitutes for an independent external audit.

## 1. Critical Trust Boundaries for External Review

| Boundary ID | Component & Files | Security Invariants Verified Internally | Primary Audit Focus for External Reviewers |
|---|---|---|---|
| **TB-01: Untrusted Media Parsers** | `crates/cryptolens-provenance/src/ingestion.rs`, `crates/cryptolens-video/src/bmff.rs` | `#![forbid(unsafe_code)]`; magic-byte verification; strict `MAX_MEDIA_BYTES`, `IEND` trailing-garbage checks, `stsz`/`stsc` allocation caps, `moof`/`sinf` rejection | Inspect 64-bit box size integer arithmetic, `stsc` expansion edge cases, and nested JUMBF superbox depth (`fuzz/fuzz_targets/` has 9 harnesses) |
| **TB-02: Offline C2PA & PKI Policy** | `crates/cryptolens-provenance/src/c2pa_adapter.rs`, `crates/cryptolens-policy/src/trust_policy.rs` | Zero network egress (`offline_strict`), `RFC 3161` TSA expiry separation, parent-ingredient failure propagation (`status_map.rs`) | Review `c2pa-rs 0.92.5` settings normalization, `RUSTSEC-2023-0071` non-reachability, and offline revocation ambiguity reporting |
| **TB-03: Creator Signing & Keys** | `crates/cryptolens-engine/src/creator.rs`, `crates/cryptolens-provenance/src/signing.rs` | `--passphrase-env` PKCS#8 encrypted PEM, leaf-to-key SPKI equality check, `Zeroize` wrappers, `hard_link`/`symlink` noclobber, receipt-first atomic swap | Audit passphrase UX boundary (`HORIZON-02`: no interactive TTY/OS keychain yet) and post-watermark `TrustMark Q -> C2PA -> Spatial` commit atomicity |
| **TB-04: Evidence Bundle Fail-Closed** | `crates/cryptolens-engine/src/report.rs`, `crates/cryptolens-cli/src/main.rs` | Rejects empty `artifacts[]`, requires mandatory `audit_report.json` + `.html`, enforces ADS/UNC/reserved-name/case confinement, verifies `report_digest_valid` and ES256 `--require-signature --expected-signer` | Audit case-insensitive filesystem path canonicalization and report-signature vs media-signature UI separation |
| **TB-05: Browser MV3 & Worker CSP** | `web/extension/manifest.json`, `web/src/{extension_background,extension_popup,worker,main}.ts` | Strictly `["activeTab","contextMenus","storage"]`, zero `host_permissions`, `script-src 'self' 'wasm-unsafe-eval'`, SVG `data:` rejection, `0` external Chrome requests | Audit Web Worker message size limits, ORT WASM model SHA-256 gating before `InferenceSession.create()`, and context-menu `HandoffRecord` lifecycle |
| **TB-06: Evidence Fusion Policy** | `crates/cryptolens-policy/src/fusion_v2.rs`, `src/cryptolens_ref/fusion_v2.py` | Cycle-bounded corroboration DAG (`<=256` nodes, `<=512` edges, depth `<=32`), Belnap 4-valued claims, `P(ABSTAIN|detected_hard_violation)=0`, differential parity across Rust/Py/TS | Stress-test `CF-01`–`CF-09` & `VCF-01, VCF-02, VCF-04, VCF-05` edge combinations when multiple soft-bindings conflict |

## 2. Included Audit Artifacts
- **9 libFuzzer Targets:** `fuzz/Cargo.toml` (`fuzz_c2pa_parser`, `fuzz_ingestion`, `fuzz_bmff_parser`, `fuzz_spatial_proof`, `fuzz_temporal_proof`, `fuzz_evidence_bundle`, `fuzz_model_lock`, `fuzz_policy_reconcile`, `fuzz_watermark_registry`).
- **Property Suites:** `bastion_properties.rs` (`5`), `spatial_properties_and_fuzz.rs` (`3`), `types_tdd.rs`, `tests/test_m11_bastion_security_and_properties.py` (`5`), `tests/test_pbt_and_coverage.py` (`4`).
- **Mutation Harnesses:** `scripts/run_m{05,06,07,08,09,10,11}_mutation_campaign.py` (`12/12` killed in M11).
- **SBOM & Provenance:** `reports/mission-11/sbom-spdx-2.3.json` (`434` packages), `reports/mission-11/build-provenance-manifest.json`.
