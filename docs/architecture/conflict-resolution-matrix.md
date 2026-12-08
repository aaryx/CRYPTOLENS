# CRYPTOLENS Conflict Resolution Matrix (`M01-T05`)

## 1. Formal Pairwise Conflict Relation

| Conflict Code | Signal A | Signal B | Contradiction? | Resulting Labels & Required Action |
|---|---|---|---|---|
| `CF-01: INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK` | `SIGNER_ASSERTION`: `digitalCapture` (non-AI) under valid C2PA binding | `WATERMARK_OUTPUT`: `AI_WATERMARK_DETECTED` (within `watermark_max_fpr`) | **YES (CRITICAL)** | Emit `CONFLICTING_EVIDENCE` (+ preserve `VERIFIED_PROVENANCE` if math/trust valid, or `UNTRUSTED_SIGNER`). Never average away (`Nemecek2026`). |
| `CF-02: CRYPTO_BROKEN_VS_CLEAN_PASSIVE` | `CRYPTOGRAPHIC_FACT`: `INVALID` (hard binding or COSE math broken) | `PASSIVE_FORENSIC_PREDICTION`: `LOW_ANOMALY` | **YES (CRITICAL)** | Emit `INVALID_PROVENANCE` + `CONFLICTING_EVIDENCE`. Cryptographic failure strictly dominates clean passive score (prevents score dilution). |
| `CF-03: CRYPTO_INTACT_VS_PASSIVE_ANOMALY` | `CRYPTOGRAPHIC_FACT`: `VALID` hard binding + `TRUSTED` signer | `PASSIVE_FORENSIC_PREDICTION`: `ELEVATED_ANOMALY_CALIBRATED` | **YES (HIGH)** | Emit `CONFLICTING_EVIDENCE` + `MANIPULATION_SUSPECTED` (or `VERIFIED_PROVENANCE` noted as contested—e.g., pre-signing splice / liar's capture vs. passive false positive). Passive suspicion NEVER invalidates cryptographic math. |
| `CF-04: SPATIAL_VIOLATION_VS_CLEAN_PASSIVE` | `SPATIAL_INTEGRITY_PROOF`: `INVALID` (`FULL_LEAVES`/`SUBSET_PROOFS`) | `PASSIVE_FORENSIC_PREDICTION`: `LOW_ANOMALY` | **YES (CRITICAL)** | Emit `SPATIAL_INTEGRITY_VIOLATION` + `CONFLICTING_EVIDENCE`. |
| `CF-05: SIGNER_UNTRUSTED_OR_REVOKED_VS_VALID_MATH` | `CRYPTOGRAPHIC_FACT`: `VALID` | `TRUST_POLICY_OBSERVATION`: `UNTRUSTED` / `REVOKED` / `EXPIRED` | **Policy Mismatch (HIGH)** | Emit `UNTRUSTED_SIGNER` (or `INVALID_PROVENANCE` on revocation); never emit `VERIFIED_PROVENANCE` as primary summary. |
| `CF-06: CONFLICTING_SAME_CLASS_RECORDS` | Two `PASSIVE` or two `SPATIAL` records on overlapping region disagree | Disjoint `VALID` vs `INVALID` | **YES (MODERATE/HIGH)** | Emit `CONFLICTING_EVIDENCE` and trigger `abstention` if unresolved. |

## 2. Explicit NON-Conflicts (Preserved Coexistence)

| Signal A | Signal B | Why NOT a Conflict |
|---|---|---|
| `CRYPTOGRAPHIC_FACT: VALID` (C2PA intact) | `SIGNER_ASSERTION: trainedAlgorithmicMedia` | Honest provenance disclosure of synthetic generation (`VERIFIED_PROVENANCE`). |
| `CRYPTOGRAPHIC_FACT: VALID` | `SIGNER_ASSERTION: c2pa.actions` (authorized crop/color edit) | Authorized edit chain recorded in manifest. |
| `CRYPTOGRAPHIC_FACT: ABSENT` (`NO_PROVENANCE`) | `WATERMARK_OUTPUT: ABSENT` | Unsigned legacy or stripped media; neither is evidence of tampering (`Rule 7`). |
| `CRYPTOGRAPHIC_FACT: ABSENT` | `PASSIVE_FORENSIC_PREDICTION: LOW_ANOMALY` | Clean unsigned asset (`NO_PROVENANCE` + low passive anomaly, still not cryptographic proof). |
| `WATERMARK_OUTPUT: PROVENANCE_WATERMARK_DETECTED` | `TRUST_POLICY_OBSERVATION: NOT_APPLICABLE` | Watermark alone does not establish PKI creator identity without soft-binding manifest validation. |
