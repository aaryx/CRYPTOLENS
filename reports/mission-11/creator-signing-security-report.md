# Mission 11 BASTION — Creator Signing Security Report (`M11-T08`, `M11-T14`)

**Files Audited & Hardened:** `crates/cryptolens-engine/src/creator.rs`, `src/cryptolens_ref/product/__init__.py`.

## 1. Security Invariants Enforced

1. **Non-Overwriting Original Media Guarantee:**
   - Rejects identical `input_path` and `output_path` (canonicalized comparison and syntactic path equality).
   - Rejects symlink/reparse input files (`is_reparse_or_symlink(&in_meta) || !in_meta.is_file()`).
   - Rejects ANY pre-existing `output_path` via `std::fs::symlink_metadata(output_path).is_ok()`, blocking regular files, symlinks, and hard-link aliases to source before invoking C2PA signing (`p0_creator_workflow_refuses_existing_destination_and_hardlink_alias`).
   - Validates output basename via `validate_bundle_rel_path` (blocking Windows reserved names, ADS colons, bidi characters).
2. **Crash-Safe Atomic Ordering:**
   - Signs into memory, self-verifies the signed artifact BEFORE disk commit, stages to CSPRNG+PID `create_new(true)` temporary file with `TempFileGuard` RAII auto-cleanup on error, commits the receipt evidence bundle FIRST, and finalizes `output_path` via `std::fs::hard_link` noclobber.
3. **Credential Bounds & Key-to-Certificate Validation (`M11-T14`):**
   - Bounded credential reads (`MAX_CREDENTIAL_CERT_BYTES = 512 KiB`, `MAX_CREDENTIAL_KEY_BYTES = 256 KiB`).
   - Isolates the leaf certificate PEM slice (`pkcs8::Document::from_pem`) and parses PKCS#8 / SEC1 keys (`pkcs8::SecretDocument::from_pem`).
   - For ECDSA P-256 keys (`SigningKey::from_pkcs8_pem`), extracts DER SubjectPublicKeyInfo (`to_public_key_der()`) and verifies presence inside the leaf certificate DER bytes BEFORE signing (`M11-MUT-07` killed).
   - Plaintext private keys and passphrases are wrapped in `zeroize::Zeroizing` and redacted (`[REDACTED]`) in `Debug` output.
4. **Passphrase Environment Variable Risk Note:**
   - `cryptolens creator sign --passphrase-env <VAR>` reads secrets without echoing argv, **but process environment blocks remain readable by same-user processes or crash dumps**; interactive hidden stdin prompt or OS keychain integration is recommended for higher-privilege deployments.
