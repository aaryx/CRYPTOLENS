# CRYPTOLENS — Dependency & Security Advisory Triage (`M08-T03`)

**Security Run Investigated:** GitHub Actions `Security` Run [`49080165460`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49080165460)  
**Primary Skills Applied:** `supply-chain-risk-auditor`, `sharp-edges`, `audit-context-building`, `cryptolens-media-parser-security`  
**Policy Rule:** Zero suppression (`deny.toml` keeps `ignore = []`; `security.yml` runs unsuppressed `cargo audit`)  
**Task Status:** **`PASS [VERIFIED & TRANSPARENTLY DISCLOSED; UPSTREAM BLOCKED ON C2PA/RASN ECOSYSTEM]`**

---

## 1. Local & Remote Audit State

- **GitHub Actions `49080165460`:** `Repository Secret & Boundary Audit` (**PASS**, `11s`), `Cargo Deny` (**PASS**, `2m16s`), `Generate SPDX SBOM` (**PASS**, `12s`), `Cargo Audit (Unsuppressed Advisories)` (**FAIL**, `3m25s` — exit `1` disclosing `3` upstream advisories).
- **Fresh Local `cargo audit` (351 lockfile crates scanned):** Identical `1 vulnerability` (`RUSTSEC-2023-0071`) + `2 allowed warnings` (`RUSTSEC-2026-0543`, `RUSTSEC-2024-0370`).

---

## 2. Per-Advisory Triage & Reachability Analysis

| Advisory ID | Crate & Locked Version | Dependency Chain (`cargo tree -i`) | Reachability & Cryptographic Impact | Patched Versions / Dry-Run Check | Residual Risk & Decision |
|---|---|---|---|---|---|
| **`RUSTSEC-2023-0071`** *(CVSS 5.9, Medium)* | `rsa 0.9.10` | `rsa 0.9.10 <- c2pa_raw_crypto 0.3.0 <- c2pa 0.92.5 <- cryptolens-provenance <- cryptolens-fixtures` | **Signing:** CRYPTOLENS `sign_research_asset` hardcodes `SigningAlg::Es256` (`p256`); **NO RSA private-key signing or decryption paths are exposed.** **Verification:** Untrusted C2PA manifests carrying `PS256`/`RS256` invoke public-key RSA verification inside `c2pa_raw_crypto`; Marvin Attack specifically exploits private-key modular exponentiation/CRT operations (`PKCS#1 v1.5` decryption/signing). Removing `rust_native_crypto` is infeasible because OpenSSL-free pure-Rust crypto is required for `wasm32-unknown-unknown` portability. | Fixed only in pre-release `rsa >=0.10.0`. `cargo update --dry-run -p c2pa` (`0.92.5 -> 0.92.8`) still resolves `c2pa_raw_crypto 0.3.0` (`rsa ^0.9.6`). No stable upstream fix without breaking pure-Rust WASM target. | **Retain unsuppressed failure in `cargo audit`**, enforce `Es256` only in signer APIs, prohibit RSA key storage/decryption. Blocks unrestricted "production-ready" claim until upstream `c2pa_raw_crypto` migrates. |
| **`RUSTSEC-2026-0543`** *(Warning: unmaintained)* | `chrono 0.4.45` | `chrono 0.4.45 <- c2pa 0.92.5, rasn/rasn-cms/rasn-ocsp/rasn-pkix 0.28.15 <- c2pa` | Timestamp parsing & ASN.1 GeneralizedTime/UTCTime decoding inside `c2pa` and `rasn`. | `cargo update --dry-run -p chrono` shows `0.4.46` available, which still carries `unmaintained` advisory (`No fixed upgrade available`). | Disclosed openly; no runtime security vulnerability reported. |
| **`RUSTSEC-2024-0370`** *(Warning: unmaintained)* | `proc-macro-error 1.0.4` | `proc-macro-error 1.0.4 <- static-regular-grammar 2.0.2 <- iref-core 3.2.2 <- iref 3.2.2 / static-iref 3.0.0 <- c2pa 0.92.5` | **Compile-time proc-macro only** (`c2pa` IRI grammar codegen). **Zero code shipped or executed in native or `.wasm` runtime binaries.** | `No fixed upgrade is available!` | Disclosed openly; compile-time only, zero runtime attack surface. |

---

## 3. `cargo deny` Duplicate Crate Warnings

`cargo deny check bans licenses sources` exited `0` (`bans ok, licenses ok, sources ok`) while warning on expected transitive duplicates (`thiserror 1.0.69` vs `2.0.21`, `digest 0.10.7` vs `0.11.3`, `cpufeatures 0.2.17` vs `0.3.1`, `crypto-common 0.1.7` vs `0.2.2`, `block-buffer 0.10.4` vs `0.12.2`) induced between older `rsa 0.9`/`sha2 0.10` and modern RustCrypto (`p256 0.14`, `ed25519-dalek 3.0`). Zero wildcards, zero unknown registries, zero non-allowlisted licenses.
