# Mission 04 SIGNUM — Security Findings & Assurance Report

**Mission:** `M04` (SIGNUM)  
**Primary Skills Used:** `audit-context-building`, `differential-review`, `supply-chain-risk-auditor`, `cryptolens-model-governance`, `cryptolens-watermarking`, `cryptolens-privacy-engineering`, `gravitas-highstakes`

## 1. Security Posture Summary

Mission 04 expanded CRYPTOLENS with a learned watermark backend (Adobe TrustMark Variant Q ONNX), a pure-Python BCH ECC locator payload codec, a classical DCT-QIM comparison baseline, a local `OfflineProvenanceRegistry`, hybrid creator signing, and conflict-aware watermark reconciliation (`CF-07`, `INV-WM-01..09`). Several real implementation bugs and boundary risks were discovered and fixed during Mission 04 testing before closure.

## 2. Remediated Findings Discovered During Mission 04

### `SEC-M04-01` — Differential Schema Defect on Solo `CF-07` Conflict Records (`[VERIFIED & FIXED]`)
- **Affected Files:** [reconciliation.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/reconciliation.py), [reconcile.rs](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/reconcile.rs)
- **Root Cause:** When a `WatermarkOutput` record carried `watermark_state == "WATERMARK_PROVENANCE_CONFLICT"` in a bundle whose `CryptographicFact` record (`c1`) was `ABSENT` with no `declared_soft_binding_locator`, both engines emitted `cf-07-wm-c2pa` with `evidence_ids = ["w1"]` (length `1`), violating [verification-report.v1.schema.json](file:///d:/Project/CRYPTOLENS/schemas/verification-report.v1.schema.json) (`minItems: 2`).
- **Remediation:** Updated both Python and Rust reconciliation engines identically to append corroborating `CryptographicFact`, `SignerAssertion`, or `SpatialIntegrityProof` record IDs when `c2pa_sb_ids` is empty and only emit `cf-07-wm-c2pa` when `len(conflict_ids) >= 2`. Verified `14/14` passing cases in [test_watermark_policy_parity.py](file:///d:/Project/CRYPTOLENS/tests/differential/test_watermark_policy_parity.py).

### `SEC-M04-02` — Uncaught `c2pa.Reader` Exception on Unsigned/Malformed Recovered Manifests (`[VERIFIED & FIXED]`)
- **Affected File:** [registry.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/registry.py)
- **Root Cause:** `OfflineProvenanceRegistry.verify_recovered_record` verified JSON digest & file SHA-256 inside `try...except`, then invoked `c2pa.Reader(...)` outside exception handling, allowing `_C2paManifestNotFound` to escape instead of returning a normalized `REGISTRY_INTEGRITY_FAILED` failure record.
- **Remediation:** Wrapped `c2pa.Reader` parsing in fail-closed exception handling returning `RecoveredProvenanceResult(recovery_status="REGISTRY_INTEGRITY_FAILED", reference_sig_valid=False, reference_trust_status="UNTRUSTED", reference_validation_codes=("c2pa.manifest.missingOrMalformed",), ...)`.

### `SEC-M04-03` — Failed Watermark Backend Collapsing Into `NO_WATERMARK_DETECTED` (`[VERIFIED & FIXED]`)
- **Affected Files:** [reconciliation.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/reconciliation.py), [reconcile.rs](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/reconcile.rs)
- **Root Cause:** Both `_eval_watermark` (Python) and `eval_watermark` (Rust) originally treated only `Unsupported | Unavailable` as `WATERMARK_UNSUPPORTED_OR_NOT_RUN`, allowing `VerificationStatus::Failed` (e.g., ONNX runtime error or non-finite NaN logits) to report `NO_WATERMARK_DETECTED`.
- **Remediation:** Aligned `eval_watermark` / `_eval_watermark` with `eval_passive` so all-`{Unsupported, Unavailable, Failed}` watermark records report `WATERMARK_UNSUPPORTED_OR_NOT_RUN` (`INV-WM-09`), never negative detection.

### `SEC-M04-04` — Version Bit Aliasing in Raw 4-Bit BCH Trailer (`[VERIFIED & PREVENTED]`)
- **Affected Files:** [payload.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/payload.py)
- **Mechanism:** Unlike upstream reference helpers that sometimes mask or shift only lower bits of the 4-bit version trailer (`[96..100)`), `decode_bitstream_trustmark` strictly checks `schema_id in TRUSTMARK_SCHEMAS` (`{0, 1, 2, 3}`), preventing bit-flip aliasing (e.g., schema `9` -> `1`) from passing off malformed payloads as valid locators.

## 3. Supply-Chain & Model Artifact Assurance (`CWE-502` / `TB-3`)

- **Avoided Pickle/PyTorch Checkpoints Completely (`[VERIFIED]`):** Rather than deserializing `.ckpt` or `.pth` files (`CWE-502`), Mission 04 acquired pre-exported MIT-licensed Opset 17 ONNX weights (`encoder_Q.onnx` `17,312,208` B, `decoder_Q.onnx` `47,401,222` B) from Adobe `adobe/trustmark` (`4c60b9fdb4125fca3001f0803e6890a6b55371ac`) with `external_data_used: false`, pinned by SHA-256 in [model-lock.json](file:///d:/Project/CRYPTOLENS/models/model-lock.json).
- **Path Traversal & Lockfile Binding (`CWE-22`):** Both `OfflineTrustMarkOnnxBackend.from_lockfile` and `OfflineProvenanceRegistry._safe_resolve_relpath` reject `..`, drive-letter/root prefixes, and repository-root escapes.
- **Persistent Upstream Cargo Advisory (`RUSTSEC-2023-0071`):** `rsa v0.9.10` remains in the transitive dependency tree of `c2pa v0.92.5` (`c2pa_raw_crypto 0.3.0`) and is **not** suppressed in `deny.toml`. CRYPTOLENS research signing uses `ES256` exclusively; third-party RSA C2PA verification inherits upstream timing exposure.

## 4. Offline Privacy & Network Isolation Assurance (`TB-5`)

- Verified via [run_watermark_offline_canary.py](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/run_watermark_offline_canary.py) using a local HTTP loopback canary (`0` outbound requests during encode, decode, `OfflineProvenanceRegistry` recovery, `c2pa.Reader`, and `cryptolens-fixtures.exe reconcile-json`), strict `creator_opt_in=True` consent guards (`INV-WM-08`), and zero key/path leaks on disk.
