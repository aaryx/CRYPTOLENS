# CRYPTOLENS Mission 05 — M05-T01 Baseline Revalidation & Remediation Report

**Task ID:** `M05-T01`  
**Primary Skills Applied:** `audit-context-building`, `systematic-debugging`, `differential-review`, `property-based-testing`  
**Supporting Skills Applied:** `gravitas-highstakes`, `supply-chain-risk-auditor`, `verification-before-completion`

## 1. Mission 04 Baseline Independent Verification

- **Automated Tests (`task-2263` pre-remediation baseline):** `460 passed` (`265` Python with `93%` combined branch/stmt coverage, `195` Rust across all workspace targets); `cargo fmt --all --check` and `cargo clippy --workspace --all-targets -- -D warnings` exited `0`.
- **Skills, Gravitas & Model Lock (`task-2257`):** `validate_skills.py` `71/71` passed (`1` benign link warning on `writing-skills`), `test_skill_activation.py` `12/12` passed, `doctor.py` `gravitas_core_detected: true` (`SHA-256: 88a85aeccbd02ac996c45f0e1918b10e1207142f11e120d88a3ab1d0c2b0ead0`), `acquire_watermark_models.py --verify-only` exit `0` (`encoder_Q.onnx` `17,312,208 B` & `decoder_Q.onnx` `47,401,222 B`), and `31` central skills in `D:\Project\Skills` preserved untouched.
- **Git History:** Verified local commits `e3c1fc3`, `6ad9095`, `d8969c1` on `main`.

## 2. Surviving Mutation Investigation: `M04-PY-05` (`decode_bitstream_trustmark`)

- **Target:** `src/cryptolens_ref/watermark/payload.py` line 220 (`if bitflips != -1 and pad_d and (b_data[-1] & ((1 << pad_d) - 1)):`).
- **Classification:** **Reachable valid security/invariant check + harness test-scope mismatch (NOT dead or equivalent code).**
- **Root-Cause Verification:** Diagnostic inspection proved that for `ECC_5` (`61` data bits, `pad_d=3`), crafting a byte array for `"000000000000"` with trailing padding bit 63 injected (`bd[-1] |= 0x01`) yields `ecc = ['0xe9', '0xd8', '0x9', '0xbe', '0x40']` whose 5 truncated bits are `0`. Running `bch.decode` on the zero-padded data packet returns `bitflips == 1` and sets `b_d2[-1] == 0x01`. Only the trailing zero-padding invariant rejects this packet (`bitflips = -1`). `M04-PY-05` survived in M04 because the M04 mutation runner configured `M04-PY-05` to execute `tests/test_watermark_tdd.py` rather than `tests/test_m04_watermark_adversarial_and_unit.py`.
- **Remediation:** Added standalone deterministic reproducer `test_m04_py_05_minimal_bch_subbyte_padding_reproducer` + schema/padding unit checks in [test_m05_t01_remediation.py](file:///d:/Project/CRYPTOLENS/tests/test_m05_t01_remediation.py) (`pytest`: `PASS`).

## 3. Local Provenance Registry Security Audit & Hardening (`SEC-M05-01`)

- **Finding (`HIGH`):** `OfflineProvenanceRegistry` computed `record_sha256` and `manifest_sha256` using unkeyed SHA-256 digests. An adversary capable of modifying local `registry_index.v1.json` could swap `manifest_relpath` to ANY trusted third-party C2PA-signed PNG (lacking `c2pa.soft-binding` or carrying a different `c2pa.soft-binding` locator), recompute `record_sha256`/`manifest_sha256`, and pass `verify_recovered_record` -> **relabeling a decoded watermark identifier onto an unrelated signed asset**.
- **Remediation (`[VERIFIED & FIXED]`):** Hardened [registry.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/registry.py) (`verify_recovered_record`) to extract and decode active-manifest `c2pa.soft-binding` assertions and require cryptographic equality on `watermark_algorithm`, `protocol_version`, `namespace_id`, `locator_hex` (and optional `expected_payload`), failing closed with `REGISTRY_INTEGRITY_FAILED` (`registry.softBinding.missingSignedBinding` / `registry.softBinding.locatorMismatch`) when unbound. Verified via `test_registry_rejects_local_metadata_relabeling_even_when_sha256_recomputed` (`PASS`).

## 4. Watermark Transplantation, Resolution Attenuation & RustSec Audit

- **Transplantation & Resolution Attenuation:** Confirmed in `test_transplantation_and_resolution_attenuation_under_frozen_policy` that white-box residual transplantation is caught via `16/16` spatial Merkle mismatches (`SPATIAL_INTEGRITY_VIOLATION`), and confirmed `256x256` median logit margins exceed `1024x1024` under the frozen `5.794` threshold without tuning thresholds on held-out data.
- **RustSec Newly Emerged Vulnerability Patched (`RUSTSEC-2026-0662`):** Fresh `cargo audit` on `2026-12-11` detected **new `RUSTSEC-2026-0662`** (`p521 v0.14.0`, prehash key leakage published `2026-12-09`) plus yanked `ecdsa v0.17.0` and yanked `p521 v0.14.0` under `c2pa_raw_crypto v0.3.0`. Upgraded `Cargo.lock` via `cargo update -p p521 -p ecdsa` (`ecdsa -> v0.17.1`, `p521 -> v0.14.1`), clearing `RUSTSEC-2026-0662` and both yanked warnings. `RUSTSEC-2023-0071` (`rsa v0.9.10` via `c2pa_raw_crypto 0.3.0`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` (`proc-macro-error`) remain unsuppressed (`cargo deny check`: `advisories FAILED`, `bans FAILED`, `licenses ok`, `sources ok`).
- **WSL2 / Native Fuzzing Status:** `wsl -l -v` confirmed `Debian` remains `Stopped` (untouched per host rules); Linux `cargo-fuzz`/ASan remains gated to CI/Linux hosts.
