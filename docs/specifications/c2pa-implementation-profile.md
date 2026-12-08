# CRYPTOLENS C2PA Implementation Profile (`M02-T02`)

**Primary Skills:** `cryptolens-c2pa-provenance`, `research-lookup`, `literature-review`, `citation-management`, `cryptolens-applied-cryptography`  
**Target Standard References:** C2PA Technical Specification v2.1–v2.3 (`https://spec.c2pa.org/`) as implemented in verified upstream SDK `c2pa = "0.92.5"`  
**Inspected SDK & Ecosystem Artifacts:**
- **Rust SDK:** `c2pa 0.92.5` (`MIT OR Apache-2.0`, MSRV `1.96.0`, crates.io verified; configured with `default-features = false, features = ["rust_native_crypto"]`)
- **CLI Tool:** `c2patool 0.29.0` (`MIT OR Apache-2.0`, local binary SHA-256 `cc36c274...`)
- **Python Binding:** `c2pa-python 0.39.1` (`MIT OR Apache-2.0`, wrapping `c2pa-rs 0.92.4`)
- **Web SDK (npm verified for M02-T16 reference):** `@contentauth/c2pa-web 0.17.3` (`MIT`)

## 1. Profile Boundaries (What CRYPTOLENS Supports vs. Explicitly Rejects/Marks Unsupported)

1. **Manifest Store Locations:**
   - **Embedded JUMBF (`JPEG` APP11, `PNG` `caBX`):** Supported locally via bounded stream ingestion (`Cursor<&[u8]>`).
   - **External / Remote Manifest References (`dcterms:provenance` / cloud URLs):** Explicitly blocked in `offline_strict` and `cached_trust_bundle` modes; emitted as `UNAVAILABLE` / `manifest.inaccessible` without HTTP resolution.
   - **Sidecar `.c2pa` Manifest Bytes:** Supported only when explicitly supplied offline via `Reader::with_manifest_data_and_stream` with independent SHA-256 tracking (`M02-T05`).
2. **Claim Versions & Cryptographic Mechanics:**
   - Parses `c2pa.claim` / `c2pa.claim.v2`, active manifest label (`active_manifest()`), COSE_Sign1 claim signatures (`ES256`, `ES384`, `ES512`, `PS256`, `Ed25519` via `rust_native_crypto`), and canonical CBOR assertions.
   - Unknown assertions trigger no silent error suppression; unsupported `alg` values (`algorithm.unsupported`) resolve strictly to `UNSUPPORTED` (`Rule 17` fail-closed).
3. **Hard vs. Soft Bindings:**
   - **Hard Bindings (`c2pa.hash.data`, `c2pa.hash.boxes`, `c2pa.hash.bmff.*`):** Cryptographically bind byte ranges/containers; additional unexpected exclusions trigger explicit warning/inspection flags (`assertion.dataHash.additionalExclusions`).
   - **Soft Bindings (`c2pa.soft_binding`):** Explicitly isolated from cryptographic hard bindings (`Rule 9`); no remote soft-binding lookup is ever executed offline (`M02-T10`).
4. **Trust, Validity Period, Revocation & Timestamps (SDK Semantics vs. Universal Spec):**
   - **Observed SDK Behavior (`c2pa 0.92.5`):**
     - `ValidationState::Valid` ONLY guarantees structural well-formedness and cryptographic claim/binding integrity against the embedded key—NOT signer anchor trust (`C2PA-09`).
     - `ValidationState::Trusted` can still be returned offline with `signingCredential.ocsp.skipped` inside `StatusCodes::informational`, OR even alongside `timeStamp.untrusted` / `signingCredential.ocsp.inaccessible` (`LogKind::Informational` in `validation_results.rs`).
     - `c2patool 0.29.0` exits with code `0` even when `validation_state == "Invalid"` (e.g., `assertion.dataHash.mismatch`, `C2PA-05`).
   - **CRYPTOLENS Policy Mandate:** Never consume `ValidationState` or CLI exit codes alone. Parse raw `StatusCodes` (`success`, `informational`, `failure`) alongside signature certificate X.509 properties (`CryptolensTrustPolicy`) and distinguish:
     - Mathematical validity vs. trust anchor membership
     - Live-revocation-checked trust vs. offline-unchecked trust (`TRUSTED_OFFLINE_UNCHECKED`)
     - Valid pre-expiry RFC 3161 TSA vs. expired-without-TSA vs. untrusted timestamp (`M02-T06`).
5. **Historical vs. Active-Asset Verification:**
   - Active manifest is checked against the candidate media bytes. Historical manifests (reached via `c2pa.ingredient` / `parentOf` / `componentOf`) record prior claim validation & deltas (`ingredient_deltas`), **never assuming missing ingredient pixel bytes are valid**.

## 2. Cryptographic & Security Literature Context (`Golaszewski2026C2PA`)

Per `Golaszewski2026C2PA` (`arXiv:2604.24890` / `IACR ePrint 2026/804`), real-world C2PA verification depends critically on timestamp trust, exclusion-range correctness, revocation enforcement, and cross-validator consistency rather than assuming signature presence equals authenticity (`Rule 6`). Accordingly, `cryptolens-provenance` surfaces all exclusion warnings, timestamp failures, skipped revocation codes, and ingredient gaps directly into `EvidenceRecord[]`.
