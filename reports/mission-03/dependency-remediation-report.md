# CRYPTOLENS Mission 03 — Dependency Security Remediation Report (`M03-T02`)

**Primary Skills:** `supply-chain-risk-auditor`, `rust-best-practices`, `audit-context-building`, `gravitas-highstakes`  
**Audit Tooling:** `cargo audit 0.23.0` (1,629 RustSec advisories fetched), `cargo deny 0.22.3` ([deny.toml](../../deny.toml)), `cargo tree`, direct source audit of `c2pa_raw_crypto 0.3.0` and `c2pa 0.92.5`

## 1. Remediated Findings (`cargo update -p serde`)

- **Newly detected `yanked` crates (`serde`, `serde_core`, `serde_derive` `v1.0.229`)**: During the Mission 03 startup `cargo audit` & `cargo deny` sweep, `serde` `1.0.229` reported `warning[yanked]` across `crates.io`.
- **Remediation executed**: `cargo update -p serde` cleanly resolved `serde`, `serde_core`, and `serde_derive` to **`1.0.230`**, removing all 3 `yanked` warnings with zero API changes and full 86-test Rust verification passing afterward.

## 2. Detailed Advisory & Reachability Triage

| Advisory / Finding | Crate & Path | Upstream Solution Status | Reachability & Cryptographic Exposure | Action & Policy Disposition |
|---|---|---|---|---|
| **`RUSTSEC-2023-0071`** (CVSS `5.9` Medium, Marvin Attack timing sidechannel) | `rsa v0.9.10` <- `c2pa_raw_crypto v0.3.0` <- `c2pa v0.92.5` | `c2pa v0.92.5` and `c2pa_raw_crypto v0.3.0` remain the latest releases on `crates.io` (`rsa = "^0.9.10"`). No patched `c2pa_raw_crypto` release using `rsa >= 0.10.0` exists yet. | **Source inspection of `c2pa_raw_crypto 0.3.0` (`src/rust_native/`)**: `rust_native/signers/rsa_signer.rs` **DOES compile** RSA-PSS private-key signing (`RsaPrivateKey` + `SigningKey::sign`) exposed if a caller invokes `c2pa::create_signer::from_keys(..., Ps256\|Ps384\|Ps512)`. Inside CRYPTOLENS (`cryptolens-provenance`), `verify_c2pa_asset_bytes` invokes ONLY public-key `RsaPublicKey` verification (`VerifyingKey`), and `sign_research_asset` hardcodes `SigningAlg::Es256` (`p256::ecdsa::SigningKey`, never RSA). Removing `rust_native_crypto` in favor of `c2pa/openssl` breaks `wasm32-unknown-unknown` WASM compilation and adds native C FFI memory-safety surface. | **Documented Temporary Risk Acceptance (Public-Key Verification + Hardcoded ES256 Only)**; kept **un-suppressed** in `deny.toml` (`ignore = []`). |
| **`RUSTSEC-2026-0543`** (Unmaintained Warning) | `chrono v0.4.45` <- `c2pa v0.92.5`, `rasn v0.28.15` | `No fixed upgrade is available` (`crates.io` / RustSec DB). | Used only for X.509/CMS/OCSP ASN.1 timestamp parsing inside `c2pa` / `rasn`. | **Disclosed Warning** (no patch available). |
| **`RUSTSEC-2024-0370`** (Unmaintained Proc-Macro Warning) | `proc-macro-error v1.0.4` <- `static-regular-grammar` <- `iref` <- `c2pa v0.92.5` | `No fixed upgrade is available`. | Compile-time proc-macro only; **0 bytes linked into runtime binaries or WASM output**. | **Disclosed Build-Only Warning**. |
| **`cargo deny bans` Duplicate Crate Versions** | `block-buffer`, `const-oid`, `cpufeatures`, `crypto-common`, `der`, `digest`, `getrandom`, `pem-rfc7468`, `pkcs8`, `spki`, `synstructure`, `thiserror`, `thiserror-impl` | Split between RustCrypto `0.10`/`rsa 0.9` stack and newer `digest 0.11`/`der 0.8` inside `c2pa 0.92.5` + `rasn`. | Increases compile/binary footprint (`cryptolens-spatial` reuses workspace `sha2` / `hex` without adding extra `digest` versions where possible). | **Disclosed Duplicate Warning** (un-suppressed). |

## 3. Verification Posture

- `deny.toml` preserves zero blank exclusions (`ignore = []`) so security scanners continue flagging `RUSTSEC-2023-0071` transparently until upstream `c2pa_raw_crypto` adopts `rsa >= 0.10.0`.
- [preliminary-threat-model.md](../../docs/threat-model/preliminary-threat-model.md) and [environment/mission-03-dependency-manifest.json](../../environment/mission-03-dependency-manifest.json) record exact post-remediation dependency hashes and feature flags.
