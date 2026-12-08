# CRYPTOLENS Native C2PA Integration Report (`M02-T05`)

**Primary Skills:** `cryptolens-c2pa-provenance`, `cryptolens-applied-cryptography`, `rust-best-practices`, `test-driven-development`  
**Crate:** `crates/cryptolens-provenance` (`c2pa = "0.92.5"`, `default-features = false`, `features = ["rust_native_crypto"]`)

## 1. Investigation of the Three Mission 01 Observations

| Observation | Native `c2pa 0.92.5` Root Cause & Source Evidence | Classification | CRYPTOLENS Remediation in `cryptolens-provenance` |
|---|---|---|---|
| **1. `ValidationState::Valid` returned on untrusted credentials** (`09_valid_sig_untrusted_signer.jpg`) | Intended C2PA v2.3 semantics (`c2pa-0.92.5/src/validation_results.rs` lines 46–54 & 167–171 `is_tolerated_manifest_failure_code`): `SIGNING_CREDENTIAL_UNTRUSTED` tolerates `ValidationState::Valid` when structural syntax and COSE/hard-binding math pass, reserving `Trusted` for trust-anchor matches. | **Intended SDK Semantics (Hazardous if Misinterpreted as Trust)** | `c2pa_adapter.rs` never relies on `ValidationState::Valid` as signer trust. It independently checks `signingCredential.trusted` / `untrusted` into `TRUST_POLICY_OBSERVATION` (`UNTRUSTED_SIGNER`). |
| **2. OCSP skipped offline (`signingCredential.ocsp.skipped`) inside `ValidationState::Trusted`** (`03_signed_research_trusted.jpg`) | Intended configuration semantics when `ocsp_fetch = false`: `c2pa-0.92.5/src/validation_results.rs` line 883 records `SIGNING_CREDENTIAL_OCSP_SKIPPED` as `LogKind::Informational` rather than failure, allowing `ValidationState::Trusted`. | **Intended Offline Behavior (Requires Epistemic Disclosure)** | `c2pa_adapter.rs` + `trust_policy.rs` detect `.ocsp.skipped` / `.inaccessible` / `.unknown` and keep signer trust capped at `TRUSTED_OFFLINE_UNCHECKED` with explicit revocation limitation notices. |
| **3. `c2patool 0.29.0` exits `0` on `Invalid` asset hard binding** (`05_modified_signed.jpg`) | CLI design choice in `c2patool` to report parsed manifest validation JSON on stdout with exit code `0` for valid CLI invocation rather than non-zero verification exit codes. | **CLI UX Semantics (Hazardous Automation Footgun)** | CRYPTOLENS forbids using CLI exit codes as proof of verification; native `cryptolens-provenance` consumes structured `StatusCodes` (`assertion.dataHash.mismatch` -> `CRYPTOGRAPHIC_FACT: INVALID`). |

## 2. Subtle SDK Detail Discovered During Spec Traceability (`timeStamp.*` Informational Classification)

Inspection of `c2pa-0.92.5/src/validation_results.rs` lines 894–915 shows timestamp problems (`timeStamp.mismatch`, `timeStamp.malformed`, `timeStamp.outsideValidity`, `timeStamp.untrusted`) logged alongside informational statuses when primary cert validity holds. `cryptolens-provenance/src/status_map.rs` explicitly flags all timestamp mismatch/untrusted codes across *all* status buckets so TSA expiry rescue (`M02-T06`) can never be bypassed silently.
