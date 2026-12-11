# Four-Signal Evidence Reconciliation Architecture (`M05-T14`)

**Subsystems Integrated:**
1. **C2PA Cryptographic Provenance & Trust Policy (`M02`)**: `CRYPTOGRAPHIC_FACT`, `SIGNER_ASSERTION`, `TRUST_POLICY_OBSERVATION`
2. **Authenticated Spatial Merkle Integrity (`M03`)**: `SPATIAL_INTEGRITY_PROOF` (`FULL_LEAVES`, `SUBSET_PROOFS`, `ROOT_ONLY`)
3. **Robust Watermark Soft-Binding & Offline Registry (`M04`)**: `WATERMARK_OUTPUT` (`TrustMark Q`)
4. **Passive Image Forensics & Tamper Localization (`M05`)**: `PASSIVE_FORENSIC_PREDICTION` (`TruFor`, `SAFIRE`, Classical Baselines)

---

## 1. Epistemic Dominance & Conflict Rules

CRYPTOLENS preserves heterogeneous evidence axes independently instead of computing weighted detector averages (Rule 16):

| Pair / Scenario | Conflict Rule | Resulting Behaviour |
|---|---|---|
| C2PA Valid + Trusted AND Passive Elevated (`score >= thresh` or localized `PASSIVE_ANOMALY_OBSERVED`) | `CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY` | `VERIFIED_PROVENANCE` retained on cryptographic axis; tension surfaced explicitly under `CONFLICTING_EVIDENCE` (handles pre-signing edits or passive FPs without erasing crypto state). |
| C2PA Stripped (`NO_PROVENANCE`) + Spatial `ALL_TILES_INTACT` AND Passive Elevated | `CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY` | Verified Merkle tiles defeat passive statistical false alarm; tension surfaced transparently in `conflicts` (new in M05-T14). |
| Broken C2PA Hard Binding (`INVALID_BINDING`) + Clean Passive (`LOW_ANOMALY`) | `CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM` | Cryptographic invalidity strictly dominates; clean passive score cannot rehabilitate tampered bytes. |
| Broken Spatial Tiles (`SPATIAL_VIOLATION_LOCALIZED`) + Clean Passive | `CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE` | `SPATIAL_INTEGRITY_VIOLATION` dominates `primary_summary`. |
| Watermark Registry `CURRENT_ASSET_BINDING_MISMATCH` + Clean Passive | `CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE` | Watermark-linked provenance hash mismatch remains visible even if passive detector stays below threshold (new in M05-T14). |
| Multiple Disagreeing Passive Models (e.g., ELA elevated vs TruFor low) | `CF-06_CONFLICTING_PASSIVE_DETECTORS` | Triggers `ABSTAIN` when `NO_PROVENANCE` leaves passive evidence unresolved; never suppresses disagreement. |
| Passive `INDETERMINATE_ABSTAINED` (`OOD`, low reliability, small image) + Spatial Violation | N/A (`precedence` ordering) | Both abstention trace and `SPATIAL_INTEGRITY_VIOLATION` preserved; `SPATIAL_INTEGRITY_VIOLATION` takes `primary_summary`. |

---

## 2. Python <-> Rust Differential Parity

Every rule above is implemented identically in:
- Python reference engine: `src/cryptolens_ref/reconciliation.py`
- Rust production policy crate: `crates/cryptolens-policy/src/reconcile.rs`

Verified via `tests/differential/test_four_signal_policy_parity.py` (15 cross-signal parity fixtures comparing JSON outputs field-for-field against `target/release/cryptolens-fixtures.exe`) and Rust unit integration tests `crates/cryptolens-policy/tests/four_signal_reconciliation_tests.rs`.
