# Mission 11 BASTION — Evidence Bundle Security Audit (`M11-T04`, `M11-T13`)

**Schema Versions Supported:** `cryptolens.evidence_bundle.v1` (wrapping `cryptolens.audit_report.v1.1` and backward-compatible `cryptolens.audit_report.v1`).

## 1. Fail-Closed Validation Invariants Enforced (`crates/cryptolens-engine/src/report.rs`)

1. **Manifest Size & UTF-8 / Schema Bounds:** Rejects `bundle_manifest.json` > `2 MiB` (`BUNDLE_MAX_MANIFEST_BYTES`), non-UTF-8 bytes, unknown `schema_version`, `media_retained != false`, invalid `sha256:` digests, empty `artifacts`, or `artifacts.len() > 64`.
2. **Mandatory Artifact Coverage:** Requires exact presence of both `audit_report.json` (`role: "audit_report_json"`) and `audit_report.html` (`role: "audit_report_html"`) with `json_role_count == 1` and `html_role_count == 1`.
3. **Cross-Artifact Identity Binding:** Verifies `canonical_json_string(&audit_report)` matches `manifest.audit_report_digest`, and `audit_report.media.{asset_id, format, file_size_bytes}` match `manifest.source_media`.
4. **Integrity Mode Consistency:** Rejects `unsigned_hash_manifest` with non-null `bundle_signature`, rejects `signed_es256_report_attestation` with null `bundle_signature`, and binds `"integrity_mode"` inside `canonical_unsigned_bundle_payload` before ES256 signing/verification.
5. **Policy Separation (`BundleVerifyPolicy`):**
   - `verify_evidence_bundle` checks structural/hash/signature math integrity (`trust_scope = REPORT_INTEGRITY_ONLY`).
   - `verify_evidence_bundle_with_policy` (`--require-signature`, `--expected-signer <spki.pem>`) distinguishes `FAILED_INTEGRITY_OR_STRUCTURE`, `FAILED_EXPECTED_SIGNER_MISMATCH`, `FAILED_POLICY_SIGNATURE_REQUIRED`, `EXPECTED_SIGNER_VERIFIED`, `SELF_SIGNED_MATH_VALID_UNTRUSTED_ANCHOR`, and `UNSIGNED_HASH_MANIFEST_ONLY`.
6. **In-Memory Fuzzer Boundary:** `parse_and_validate_bundle_manifest_bytes` exposes identical structure/path/hex/SPKI bounds cleanly to `fuzz_evidence_bundle`.

## 2. Browser Workspace Bundle Export Alignment (`web/src/main.ts`)

Fixed `exportBundleBtn` to record both `audit_report.json` and `audit_report.html` and sign the sorted canonical manifest payload matching the Rust schema contract (`integrity_mode` included).
