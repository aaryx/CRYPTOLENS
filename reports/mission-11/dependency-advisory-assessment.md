# Mission 11 BASTION — Dependency & Security Advisory Assessment (`M11-T10`, `M11-T31`, `M11-T32`)

**Tooling Executed:** `cargo audit --json` (Advisory DB `1,650` advisories, `2026-12-14`), `cargo tree -p cryptolens-cli -i ...`, `cargo deny check licenses bans sources`, `npm audit --prefix web --json`, and `.venv\Scripts\python.exe -m pip check`.  
**Policy Rule:** **Zero advisories suppressed.** Unresolved upstream findings remain intentionally visible in `deny.toml` and `.github/workflows/security.yml`.

---

## 1. RustSec Findings (`cargo audit`)

| Advisory ID | Crate & Locked Version | Severity / Type | Exact Dependency Path (`cargo tree`) | Reachability & Cryptographic Impact | Patched Upstream Version & Decision |
|---|---|---|---|---|---|
| **`RUSTSEC-2023-0071`** | `rsa 0.9.10` | Vulnerability (Marvin Attack timing side-channel in RSA private decryption) | `cryptolens-cli` -> `cryptolens-provenance` -> `c2pa 0.92.5` (`rust_native_crypto`) -> `c2pa_raw_crypto 0.3.0` -> `rsa 0.9.10` | CRYPTOLENS creator signing exclusively uses ECDSA P-256 (`p256`/`ES256`); however `c2pa` retains `rsa` transitively via `rust_native_crypto` for C2PA signature/PKCS#1 parsing compatibility. Private-key RSA decryption is not invoked by CRYPTOLENS APIs. | **No patched `0.9.x` release on crates.io** (`0.10.0-rc` pre-release only, incompatible with `c2pa 0.92.5`). **Retain unsuppressed**; blocks unmitigated general PKCS#1 v1.5 decryption claims. |
| **`RUSTSEC-2026-0543`** | `chrono 0.4.45` | Warning (`unmaintained`) | `cryptolens-cli` -> `cryptolens-engine` -> `chrono 0.4.45`, and `c2pa 0.92.5` -> `rasn* 0.28.15` -> `chrono 0.4.45` | Used strictly for RFC 3339 timestamps (`Utc::now().to_rfc3339()`) and `rasn` ASN.1 time parsing inside `c2pa`. | Maintainer notice in advisory DB; `c2pa` retains `chrono 0.4.x`. **Retain unsuppressed.** |
| **`RUSTSEC-2024-0370`** | `proc-macro-error 1.0.4` | Warning (`unmaintained`, proc-macro only) | `c2pa 0.92.5` -> `iref` / `static-iref` -> `static-regular-grammar 2.0.2` -> `proc-macro-error 1.0.4` | **Compile-time proc-macro only** (`c2pa` URI macros). Zero runtime code compiled into `cryptolens` binary or `.wasm` artifacts. | Upstream inside `iref` dependency tree; cannot be removed while using `c2pa 0.92.5`. **Retain unsuppressed.** |

## 2. Ecosystem Gate Summary

- **`cargo deny check licenses bans sources`:** `bans ok, licenses ok, sources ok` (clean dual/permissive license policy; transient duplicate version warnings e.g. `block-buffer 0.10.4 / 0.12.2` and `thiserror-impl 1.0.69 / 2.0.21` documented inside `c2pa` dependency tree).
- **`npm audit --prefix web`:** `0` info, `0` low, `0` moderate, `0` high, `0` critical (`0` total vulnerabilities across `41` locked npm packages).
- **`pip check`:** `No broken requirements found` (`16` pinned runtime packages in `requirements-ci.txt`). Note: offline `pip-audit` package database was not installed offline; version pinning is audited via SPDX SBOM + lockfiles.
