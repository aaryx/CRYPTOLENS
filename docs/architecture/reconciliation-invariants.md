# CRYPTOLENS Reconciliation Policy Invariants (`M01-T05`)

Every implementation and test suite (unit, property-based, adversarial, mutation) MUST uphold these invariants unconditionally:

1. **INV-01 (No Scalar Authenticity %)**: No output field may represent an aggregate `authenticity_percentage` or linear weighted average across heterogeneous evidence classes (`Rule 16`).
2. **INV-02 (Missing Provenance Neutrality)**: `CRYPTOGRAPHIC_FACT == ABSENT` alone MUST NEVER produce `INVALID_PROVENANCE`, `MANIPULATION_SUSPECTED`, or `SPATIAL_INTEGRITY_VIOLATION` (`Rule 7`).
3. **INV-03 (No Score Dilution)**: If any `CRYPTOGRAPHIC_FACT` is `INVALID` or any `SPATIAL_INTEGRITY_PROOF` is `INVALID`, the primary summary MUST NEVER be `VERIFIED_PROVENANCE` or `NO_PROVENANCE`, regardless of how many passive/watermark signals report clean (`0.0`).
4. **INV-04 (Math vs. Trust Separation)**: `CRYPTOGRAPHIC_FACT == VALID` paired with `TRUST_POLICY_OBSERVATION in {UNTRUSTED, REVOKED, EXPIRED}` MUST NEVER emit `VERIFIED_PROVENANCE` as `primary_summary`.
5. **INV-05 (Offline Revocation Honesty)**: When `mode == "offline_strict"` and revocation is unchecked (`TRUSTED_OFFLINE_UNCHECKED`), `axes.signer_trust` MUST equal `TRUSTED_OFFLINE_UNCHECKED` (never `TRUSTED_REVOCATION_CHECKED`), and `limitations[]` MUST state the offline revocation boundary.
6. **INV-06 (ROOT_ONLY Spatial Non-Localization)**: A `SPATIAL_INTEGRITY_PROOF` with `reference_mode == "ROOT_ONLY"` and `verification_status == "INVALID"` MUST resolve `axes.spatial_proof` to `ROOT_ONLY_BROKEN_UNLOCALIZABLE` and MUST NEVER emit localized modified tile coordinates.
7. **INV-07 (Conflict Preservation)**: Whenever a conflict in `CF-01`..`CF-06` is present, `conflicts[]` MUST be non-empty and `CONFLICTING_EVIDENCE` MUST appear in `summary_labels[]`.
8. **INV-08 (Permutation / Input-Order Invariance)**: Reconciling `[e_1, e_2, ..., e_n]` MUST produce identical `axes`, `summary_labels`, `primary_summary`, `abstention`, and `conflicts` (modulo deterministic sorting by `evidence_id`) for any permutation of the input list.
9. **INV-09 (Passive Non-Override)**: `PASSIVE_FORENSIC_PREDICTION` (`Rule 8`) alone MUST NEVER set `axes.content_integrity = HARD_BINDING_BROKEN` or `axes.provenance_status = INVALID_BINDING`.
10. **INV-10 (Fail-Closed Malformed & NaN Rejection)**: Missing required fields, duplicate `evidence_id`, mismatched `asset_id`, `NaN`/`Infinity` scores, or policy-version mismatches MUST raise a deterministic validation error (never silently coerce to passing).
11. **INV-11 (Unsupported/Unavailable Non-Pass)**: `OPERATIONAL_STATE` (`UNSUPPORTED` or `FAILED`) MUST NEVER resolve to `VERIFIED_PROVENANCE` or clean `NO_PROVENANCE`.
