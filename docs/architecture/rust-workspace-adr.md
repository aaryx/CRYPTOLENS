# CRYPTOLENS Rust Workspace Architecture & Dependency Rationale (`M02-T03`)

**Status:** ACCEPTED (Mission 02: AXIOMA)  
**Primary Skills:** `rust-best-practices`, `writing-plans`, `test-driven-development`, `cryptolens-reproducibility`, `sharp-edges`

## 1. Decision & Crate Boundaries

CRYPTOLENS establishes a minimal, pure-safe-Rust four-crate Cargo workspace anchored at `Cargo.toml` (`edition = "2021"`, `rust-version = "1.96.0"`, `license = "MIT OR Apache-2.0"`):

| Crate | Purpose | Runtime / Target Boundary | Dependency Isolation |
|---|---|---|---|
| `crates/cryptolens-types` | Versioned data models (`EvidenceRecord`, `PolicyConfig`, `TrustPolicyConfig`, `ProvenanceGraph`, `VerificationReport`), bounded `CryptolensError`, deterministic canonical JSON helpers | Native + `wasm32-unknown-unknown` clean | `serde`, `serde_json`, `thiserror`, `sha2`, `hex` (no FS, no HTTP, no C FFI) |
| `crates/cryptolens-policy` | Offline PKI / trust-policy engine (`trust-policy.v1`), bounded media validation, C2PA-to-ontology normalization, deterministic invariant evaluation | Native + `wasm32-unknown-unknown` clean | `cryptolens-types` + Serde/SHA-256 (zero network deps) |
| `crates/cryptolens-provenance` | Bounded JPEG/PNG media ingestion (`Cursor<&[u8]>` stream bounds), native `c2pa = "0.92.5"` adapter, bounded ingredient/manifest provenance graph inspection, research-only signing module | Native verified; WASM feasibility isolated & tested separately (`M02-T16`) | `c2pa = { version = "0.92.5", default-features = false, features = ["rust_native_crypto"] }` (explicitly omits `default_http`, `fetch_remote_manifests`, and `openssl`) |
| `crates/cryptolens-fixtures` | Deterministic research PKI (`*.test` only), 40+ adversarial C2PA corpus generator, Rust–Python differential CLI binary, performance benchmark harness | Native test/harness tooling only (never bundled into verifier WASM) | `cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, `c2pa` |

## 2. Hard Safety & Compilation Lints

Enforced workspace-wide via `[workspace.lints]`:
- `rust.unsafe_code = "forbid"` — zero `unsafe` Rust anywhere in workspace crates.
- `clippy.unwrap_used = "deny"`, `clippy.expect_used = "deny"`, `clippy.panic = "deny"`, `clippy.todo = "deny"`, `clippy.unimplemented = "deny"` — forbids panic-based handling of untrusted inputs (explicit `Result<T, CryptolensError>` everywhere; permitted only inside `#[cfg(test)]` modules).

## 3. Dependency Rationale (`c2pa 0.92.5` Feature Selection)

By default, `c2pa` pulls `openssl` (native C build dependency, breaks `wasm32` targets) and `default_http` (`http_reqwest`, `http_ureq`, `http_wasi`, `http_wstd`). Configuring:
```toml
c2pa = { version = "0.92.5", default-features = false, features = ["rust_native_crypto"] }
```
accomplishes three Mission 02 goals simultaneously:
1. Eliminates compile-time HTTP transport crates (`reqwest`, `ureq`) from the core verification binary (`M02-T10` defense-in-depth).
2. Uses audited pure-Rust cryptography (`rust_native_crypto`) instead of vendored OpenSSL C bindings, aligning `x86_64-pc-windows-msvc` and `wasm32-unknown-unknown` compatibility.
3. Ingests assets strictly from bounded byte slices (`std::io::Cursor<&[u8]>`) so exact SHA-256 hashes bind directly to the analyzed buffer without TOCTOU path substitution (`M02-T04`).

## 4. Non-Porting Decision

Mission 01's 6-axis Python reconciliation oracle (`src/cryptolens_ref/`) already passes 100 tests (`100%` statement coverage) for research analysis, and passive CV / watermark models live in Python/ONNX (`Mission 03+`). Rather than porting unrelated passive/watermark orchestration prematurely, `cryptolens-policy` focuses strictly on **provenance normalization, bounded media admission, and offline PKI trust policy**, validated differentially against `cryptolens_ref` (`M02-T11`).
