# CRYPTOLENS Evidence Semantics (`M01-T04`)

## 1. Status & Trust Enum Semantics

- **`VALID`**: The specific check ran cleanly and passed its defined mathematical, structural, or threshold test.
- **`INVALID`**: The check ran and detected an explicit violation (e.g., hash mismatch, corrupted COSE signature, invalid Merkle proof, tampered tile).
- **`ABSENT`**: Expected optional signal was not present in the asset (e.g., unsigned JPEG lacking C2PA; unwatermarked camera photo). **Never implies malicious tampering.**
- **`INDETERMINATE`**: Signal could not resolve cleanly due to ambiguity, degraded input (e.g., `<64px` or heavy recompression), or offline revocation gap.
- **`UNSUPPORTED`**: Asset container/codec or requested check is outside supported bounded parser/model capabilities.
- **`UNAVAILABLE`**: Required optional dependency, reference leaf set, or model weight is unavailable locally (never silently treated as `VALID`).
- **`FAILED`**: Bounded execution error, malformed input rejection, or timeout (`OPERATIONAL_STATE`).

## 2. Semantic Separation Rules

1. **Trusted Signature != Depicted Truth**: A `VALID` `CRYPTOGRAPHIC_FACT` + `TRUSTED_VERIFIED` `TRUST_POLICY_OBSERVATION` establishes *who signed what claim on which bytes*—never whether the photographed event occurred honestly in the physical world (`Rule 6`).
2. **Declared Synthetic != Invalid Provenance**: A valid C2PA manifest containing `SIGNER_ASSERTION: trainedAlgorithmicMedia` has `VERIFIED_PROVENANCE` (the provenance claim is intact and honest), while recording synthetic origin in attributes.
3. **Calibrated Score != Cryptographic Certainty**: `PASSIVE_FORENSIC_PREDICTION` must set `calibration.is_probabilistic = true` and carry `calibrated`, `threshold_applied`, and `ece` (where calibrated); `CRYPTOGRAPHIC_FACT` sets `calibration.is_probabilistic = false`.
4. **Offline Revocation Honesty**: When `execution_environment.mode == "offline_strict"` and no fresh stapled OCSP/CRL covers the verification window, `trust_status` MUST be `TRUSTED_OFFLINE_UNCHECKED`, never `TRUSTED_VERIFIED`.
