# Mission 11 BASTION — Cryptographic Verification Audit (`M11-T09`, `M11-T11`, `M11-T12`, `M11-T13`)

**Audit Scope:** C2PA adapter (`crates/cryptolens-provenance/src/c2pa_adapter.rs`), offline PKI policy (`crates/cryptolens-policy/src/trust_policy.rs`), spatial commitments (`crates/cryptolens-spatial/src/localize.rs`), temporal commitments (`crates/cryptolens-video/src/temporal_commit.rs`), and ES256 evidence bundle signatures (`crates/cryptolens-engine/src/report.rs`).

## 1. Audited Invariants & Controls

- **C2PA Fail-Closed Validation (`c2pa_adapter.rs`):**
  - Unknown SDK validation codes (`!m.is_known_code`) force `VerificationStatus::Unsupported` rather than silently succeeding (`proptest_random_validation_code_never_silently_becomes_valid`).
  - Remote manifest references (`manifest.inaccessible`) fail cleanly under `offline_strict` without outbound fetches.
  - Ancestor ingredient delta failures (`ingredient_deltas`) are emitted as explicit `c2pa.ingredient_history_validation` invalid records rather than concealed behind valid outer signatures (`corrupted_ingredient_history_failure_is_surfaced_without_silently_hiding_behind_outer_sig`).
- **Offline PKI Policy (`trust_policy.rs`):**
  - Enforces `allow_self_signed == false` (`PolicyViolation` if set), KeyUsage/EKU constraints (`1.3.6.1.5.5.7.3.4` emailProtection, `1.3.6.1.5.5.7.3.36` documentSigning), expired certificates fail unless covered by a verified trusted RFC 3161 TSA token (`has_trusted_signing_time && TimestampStatus::VerifiedTrusted`), stale trust lists > `max_trust_list_age_days` downgrade to `TrustStatus::Unknown`, and offline mode never promotes unchecked anchors to `TrustedVerified` (`TrustedOfflineUnchecked`).
  - `TrustProfile::ResearchOnlyTest` unconditionally keeps `production_trusted = false`.
- **Spatial & Temporal Merkle Commitments:**
  - Spatial commitments use domain-separated leaf (`LEAF_TAG || image_id || dims || row || col`) vs internal node tags (`RFC 9162`), strictly reject `RootOnly` tile localization (`authenticated_mismatch` without false coordinates), and pass all `14` KAT/property tests (`cryptolens-spatial`).
  - **Temporal Commitment Hardening (`M11-T12`, `temporal_commit.rs`):** Added missing bounds (`1 <= frame_count <= 18_000`, `candidate_frames.len() <= 18_000`) and strict verification of sequential `expected_frames[idx].frame_index == idx` + monotonic `pts_us` inside `verify_temporal_commitment`, closing a gap where an untrusted serialized bundle could carry forged/non-sequential expected frame indices (`M11-MUT-08` killed).
- **Evidence Bundle Attestation (`M11-T13`):**
  - Signatures (`ES256` P-256) now commit `"integrity_mode"` inside `canonical_unsigned_bundle_payload`, strictly enforce `"signed_es256_report_attestation"` <-> non-null `bundle_signature` parity, and support `--require-signature` / `--expected-signer <spki.pem>` policy enforcement (`TrustScope::REPORT_INTEGRITY_ONLY`).
