# Mission 11 BASTION — Property-Based Testing Report (`M11-T27`)

## 1. Rust `proptest` Properties (`crates/cryptolens-engine/tests/bastion_properties.rs`)

1. **`proptest_bundle_path_confinement_rejects_traversal_devices_ads_and_bidi`:** Generates randomized Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`, `LPT9` with extensions), ADS colons, `../` traversals, `\` delimiters, leading spaces, trailing dots/spaces, and Unicode Bidi overrides (`U+202E`); asserts `validate_bundle_rel_path` rejects 100% of dangerous inputs. (Note: exposed a generator edge case `"a..json"` during creation; refined generator to distinguish valid multi-dot filenames from trailing-dot `"a."`.)
2. **`proptest_bundle_path_accepts_strictly_safe_normalized_names`:** Confirms clean `[a-z0-9_]/[a-z0-9_].{json,html,txt}` paths consistently pass normalization.
3. **`proptest_arbitrary_bundle_manifest_bytes_never_panic`:** Feeds arbitrary `0..2048`-byte slices to `parse_and_validate_bundle_manifest_bytes` and `parse_and_validate_model_lock_json` with zero panics.
4. **`proptest_arbitrary_filesystem_manifest_bytes_always_fail_closed`:** Writes arbitrary `bundle_manifest.json` bytes to disk and confirms `verify_evidence_bundle` never reports `all_artifact_hashes_valid == true`.
5. **`signed_bundle_any_manifest_bitflip_is_caught_fail_closed`:** Mutates `legal_disclaimer` by 1 byte on a signed bundle; confirms ES256 signature verification fails closed (`!signature_math_valid`, `!policy_satisfied`).

## 2. Python `hypothesis` Properties (`tests/test_m11_bastion_security_and_properties.py`)

1. **`test_hypothesis_forbidden_video_uris_always_rejected`:** Verifies `http://`, `https://`, `rtmp://`, `file:///`, `concat:` raise `VideoDecoderError("FORBIDDEN_URI_INPUT")`.
2. **`test_hypothesis_watermark_locator_roundtrip_or_fail_closed`:** Generates arbitrary 48-bit locators and non-zero `1..=511` namespaces; verifies exact `encode_locator_payload` -> `encode_bitstream_trustmark` (`100` floats) -> `decode_locator_payload` recovery.
3. **`test_hypothesis_wrong_version_watermark_bitstrings_never_crash`:** Feeds random 100-bit vectors to `decode_bitstream_trustmark` across 50 examples cleanly.
4. **Negative Schema & Path Confinement Regression:** Verifies `cryptolens.audit_report.v1.1` rejects legacy `"missing"` and missing `"executed"` keys, and `OfflineForensicOnnxBackend` rejects `../outside.onnx`, internal `models/../inside_dotdot.onnx`, and empty `""` paths with `MODEL_PATH_TRAVERSAL`.
