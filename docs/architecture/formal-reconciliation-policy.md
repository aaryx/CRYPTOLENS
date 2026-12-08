# CRYPTOLENS Formal Evidence Reconciliation Policy (`M01-T05`)

- **Policy Schema**: [policy.v1.schema.json](../../schemas/policy.v1.schema.json)
- **Logical Foundation**: Belnap–Dunn paraconsistent conflict preservation (`Coniglio2023BelnapSixValued`) + Lexical Epistemic-Tier Precedence + Selective Abstention (`Geifman2017Selective`).

## 1. Multi-Axis Output Architecture

Rather than collapsing observations into a single scalar score, the reconciliation policy computes six independent status axes plus explicit `conflicts[]`, `summary_labels[]` (non-mutually-exclusive), `primary_summary`, `abstention`, and `decision_trace[]`:

1. **`provenance_status`**: `VERIFIED_BINDING | INVALID_BINDING | NO_PROVENANCE | MALFORMED_MANIFEST | UNSUPPORTED | UNAVAILABLE`
2. **`signer_trust`**: `TRUSTED_REVOCATION_CHECKED | TRUSTED_OFFLINE_UNCHECKED | UNTRUSTED_SIGNER | REVOKED_SIGNER | EXPIRED_WITHOUT_TSA | NOT_APPLICABLE`
3. **`content_integrity`**: `HARD_BINDING_INTACT | HARD_BINDING_BROKEN | NO_HARD_BINDING`
4. **`spatial_proof`**: `ALL_TILES_INTACT | SPATIAL_VIOLATION_LOCALIZED | ROOT_ONLY_INTACT | ROOT_ONLY_BROKEN_UNLOCALIZABLE | PROOF_MISSING_OR_MALFORMED | NOT_AVAILABLE`
5. **`watermark_evidence`**: `AI_WATERMARK_DETECTED | PROVENANCE_WATERMARK_DETECTED | NO_WATERMARK_DETECTED | WATERMARK_UNSUPPORTED_OR_NOT_RUN`
6. **`forensic_suspicion`**: `LOW_ANOMALY | ELEVATED_ANOMALY_CALIBRATED | DEGRADED_OR_OOD_ABSTAINED | NOT_RUN`

## 2. Deterministic Evaluation Pipeline

1. **Input & Integrity Guard**: Validate schema, unique `evidence_id`s, consistent `asset_id` across all records, finite numeric bounds (`[0.0, 1.0]`, reject `NaN`/`Inf`), and matching `policy_version`. Malformed/conflicting-ID inputs fail closed (`ANALYSIS_FAILED`).
2. **Operational & Unsupported Gate**: If asset ingestion reported `UNSUPPORTED` or `FAILED` (`OPERATIONAL_STATE`), emit `UNSUPPORTED_ASSET` / `ANALYSIS_FAILED` immediately without claiming verification.
3. **Axis Evaluation**: Derive each of the 6 axes strictly from its designated `evidence_class` records (no cross-class dilution).
4. **Conflict Detection (`C(E)`)**: Evaluate the formal pairwise conflict relation (`conflict-resolution-matrix.md`), emitting non-collapsing `CONFLICTING_EVIDENCE` whenever contradictions occur.
5. **Non-Exclusive Label Assembly**: Append all applicable policy labels (`VERIFIED_PROVENANCE`, `UNTRUSTED_SIGNER`, `SPATIAL_INTEGRITY_VIOLATION`, `CONFLICTING_EVIDENCE`, `MANIPULATION_SUSPECTED`, etc.).
6. **Abstention & Primary Summary Precedence**: Compute `primary_summary` via deterministic lexical precedence:
   `ANALYSIS_FAILED` > `UNSUPPORTED_ASSET` > `INVALID_PROVENANCE` (hard-binding/signature broken) > `SPATIAL_INTEGRITY_VIOLATION` > `CONFLICTING_EVIDENCE` > `UNTRUSTED_SIGNER` > `MANIPULATION_SUSPECTED` (when no valid trusted binding overrides or when passive anomaly triggers without contradiction) > `VERIFIED_PROVENANCE` (when provenance binding intact & trusted; noting offline-unchecked trust in limitations) > `ABSTAIN` / `INSUFFICIENT_EVIDENCE` / `NO_PROVENANCE`.
   *Crucial nuance*: If `NO_PROVENANCE` and input is degraded/OOD (`DEGRADED_OR_OOD_ABSTAINED`) or passive/watermark unavailable, `abstention.abstained = true` (`ABSTAIN` / `INSUFFICIENT_EVIDENCE` alongside `NO_PROVENANCE`).
