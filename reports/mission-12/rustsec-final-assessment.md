# CRYPTOLENS — RustSec Supply-Chain Advisory Final Assessment (`M12-T27`)

- **Skills Applied:** `supply-chain-risk-auditor`, `sharp-edges`, `audit-context-building`, `gravitas-highstakes`
- **Verification Basis:** Live `cargo audit --json` & `cargo deny check licenses bans sources` re-verified cleanly at Mission 12 startup (`2026-12-15`, Advisory DB `1,650` advisories).
- **Policy Enforcement:** **Zero advisories suppressed in `deny.toml` or `.github/workflows/security.yml`.**

## 1. Exact Transitive Advisory Matrix

| Advisory ID | Crate & Locked Version | Advisory Classification | Exact Dependency Path (`cargo tree`) | Reachability & Cryptographic / Runtime Exposure | Upstream Fix Availability & CRYPTOLENS Disposition |
|---|---|---|---|---|---|
| **`RUSTSEC-2023-0071`** | `rsa 0.9.10` | **Vulnerability** (Marvin timing side-channel during RSA PKCS#1 v1.5 private decryption) | `cryptolens-cli` / `cryptolens-engine` -> `cryptolens-provenance` -> `c2pa 0.92.5` -> `c2pa_raw_crypto 0.3.0` -> `rsa 0.9.10` | CRYPTOLENS signing (`creator.rs`, `signing.rs`) strictly enforces **ECDSA P-256 (`ES256`)** and refuses RSA private decryption. Reachable code paths remain restricted to `c2pa`'s `rust_native_crypto` public signature verification / ASN.1 parsing. Regardless, keeping vulnerable `rsa` in the compiled dependency graph poses supply-chain & static-gate policy exposure. | **Unfixed on `crates.io` (`0.9.10` is latest stable; `0.10.0-rc` incompatible with `c2pa 0.92.5`)**. Retained **unsuppressed**; blocks general PKCS#1 v1.5 private decryption claims and Chrome Web Store / unmitigated enterprise sign-off (`HORIZON-01`). |
| **`RUSTSEC-2026-0543`** | `chrono 0.4.45` | **Warning** (`unmaintained` advisory) | Direct in `cryptolens-engine` / `cryptolens-fixtures` AND transitive via `c2pa 0.92.5` -> `rasn* 0.28.15` -> `chrono 0.4.45` | Used only for RFC 3339 timestamp formatting (`Utc::now().to_rfc3339()`) and `rasn` UTCTime/GeneralizedTime parsing. Zero known memory-safety or signature bypass vulnerability demonstrated. | Upstream `c2pa` dependency pins `chrono 0.4.x`. Retained **unsuppressed**; migrate once `c2pa` drops/replaces `chrono`. |
| **`RUSTSEC-2024-0370`** | `proc-macro-error 1.0.4` | **Warning** (`unmaintained`, build-time proc-macro) | `c2pa 0.92.5` -> `iref` / `static-iref` -> `static-regular-grammar 2.0.2` -> `proc-macro-error 1.0.4` | Executes **strictly at compile time** during macro expansion for static IRI constants; zero machine code emitted into runtime binaries or `.wasm` artifacts. | Zero runtime exposure; upstream `iref` dependency retained **unsuppressed**. |

## 2. Ecosystem Supply-Chain Cleanliness
- **`cargo deny check licenses bans sources`:** **PASS** (`bans ok, licenses ok, sources ok`; transient duplicates like `block-buffer` and `thiserror-impl` inside `c2pa` documented).
- **`npm audit --prefix web`:** `0` vulnerabilities across `41` locked npm dependencies.
- **`pip check` & SPDX 2.3:** `No broken requirements found` (`16` pinned Python deps in `requirements-ci.txt`; `434`-package SPDX 2.3 SBOM in `reports/mission-11/sbom-spdx-2.3.json`).
