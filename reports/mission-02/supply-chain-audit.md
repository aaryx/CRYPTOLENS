# CRYPTOLENS Mission 02 — Supply-Chain Security & Dependency Audit (`M02-T14`)

**Primary Skills:** `supply-chain-risk-auditor`, `rust-best-practices`, `audit-context-building`, `verification-before-completion`  
**Tools Executed:** `cargo audit 0.23.0`, `cargo deny 0.22.3` ([deny.toml](../../deny.toml)), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`

## 1. Gate Summary (`340` Locked Dependencies Scanned)

| Audit Check | Outcome | Observed Result |
|---|---|---|
| `cargo fmt --all --check` | **PASS** | Formatting clean across all 4 crates (`cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, `cryptolens-fixtures`). |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Zero warnings (`unsafe_code = "forbid"`, `unwrap_used`/`expect_used`/`panic` denied in library/CLI code). |
| `cargo deny check licenses` | **PASS** | All `340` crates resolve under approved OSI licenses (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0`). |
| `cargo deny check sources` | **PASS** | All dependencies sourced strictly from verified `crates.io-index` or workspace paths (zero git/unknown registries). |
| `cargo audit` & `cargo deny check advisories` | **1 Advisory + 2 Warnings (DISCLOSED, NOT SUPPRESSED)** | See Risk Assessment below (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, `RUSTSEC-2024-0370`). |
| `cargo deny check bans` | **Duplicate Warnings** | Transitive duplicate crate major/minor versions inside `c2pa 0.92.5` tree (`thiserror 1.0/2.0`, `sha2 0.10/0.11`, `der 0.7/0.8`, `spki 0.7/0.8`, `pem-rfc7468 0.7/1.0`, `getrandom 0.2/0.3/0.4`). |

## 2. Unresolved Advisory Risk Assessment (`deny.toml` `ignore = []`)

1. **`RUSTSEC-2023-0071` (`rsa v0.9.10`, CVSS 5.9 Medium — Marvin Attack Timing Sidechannel)**
   - **Provenance:** Pulled transitively by `c2pa 0.92.5 -> c2pa_raw_crypto 0.3.0 -> rsa ^0.9.10` (chosen via pure-Rust `rust_native_crypto` backend).
   - **Risk Analysis:** The vulnerability leaks private RSA keys via PKCS#1 v1.5 decryption/signing timing variation over networks. CRYPTOLENS research signing uses **ECDSA P-256 (`ES256`)**, offline local verification executes public RSA certificate verification (public moduli/exponents only, zero secret key material), and no remote service endpoint exists.
   - **Remediation Path:** Monitor upstream `c2pa_raw_crypto` upgrade to `rsa >= 0.10.0`, or evaluate `openssl` backend on future hardened Linux server deployments. Blanket suppression is intentionally avoided in [deny.toml](../../deny.toml).
2. **`RUSTSEC-2026-0543` (`chrono v0.4.45` — Unmaintained Warning)** & **`RUSTSEC-2024-0370` (`proc-macro-error v1.0.4` — Unmaintained Proc-Macro Warning)**
   - **Risk Analysis:** Transitive dependencies in upstream `c2pa` / `proptest` trees (`proc-macro-error` is compile-time proc-macro only).
3. **Compile-Time Network Removal Verified:** Setting `default-features = false, features = ["rust_native_crypto"]` on `c2pa 0.92.5` omits `http_reqwest`, `http_ureq`, `http_wasi`, and `openssl` native C builds from the dependency graph. Third-party binaries (`third-party/`) remain excluded via `.gitignore`.
