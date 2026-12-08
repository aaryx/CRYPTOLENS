# CRYPTOLENS Formal Evidence Ontology (`M01-T04`)

- **Schema Anchor**: [evidence.v1.schema.json](../../schemas/evidence.v1.schema.json), [verification-report.v1.schema.json](../../schemas/verification-report.v1.schema.json)
- **Version**: `cryptolens.evidence.v1`

## 1. Seven Mutually Distinct Evidence Classes

| # | `evidence_class` | Epistemic Nature | Examples | Probabilistic? | Can Prove Real-World Truth? |
|---|---|---|---|---|---|
| 1 | `CRYPTOGRAPHIC_FACT` | Deterministic mathematical check relative to embedded key/bytes | `COSE_Sign1` signature math, `c2pa.hash.data` / BMFF digest, hash exclusion bounds | **No** (`is_probabilistic: false`) | **No** |
| 2 | `SIGNER_ASSERTION` | Claim stated *by* a signer inside a manifest | `c2pa.actions` (`digitalCapture`, `trainedAlgorithmicMedia`), `claim_generator` | **No** (self-reported claim) | **No** (trust depends on `TRUST_POLICY_OBSERVATION`) |
| 3 | `TRUST_POLICY_OBSERVATION` | PKI & policy evaluation against trust store | `RFC 5280` path validity, EKU, `RFC 3161` TSA, `RFC 6960` OCSP/CRL or `TRUSTED_OFFLINE_UNCHECKED` | **No** | **No** |
| 4 | `SPATIAL_INTEGRITY_PROOF` | Reference-based tile/region Merkle verification | `FULL_LEAVES`, `SUBSET_PROOFS`, `ROOT_ONLY` | **No** | **No** |
| 5 | `WATERMARK_OUTPUT` | Proactive watermark / soft-binding detector result | `TrustMark`, `WAM`, `VideoSeal`, `LIDMark` payload + BER + empirical FPR | **Yes** (`empirical_fpr`, BER) | **No** (vulnerable to transplantation/removal) |
| 6 | `PASSIVE_FORENSIC_PREDICTION` | Statistical / ML anomaly prediction on unauthenticated signal | Classical DQT/noise residual, calibrated IMDL probability/mask | **Yes** (calibrated score + ECE) | **No** (Rule 8: never proof) |
| 7 | `OPERATIONAL_STATE` | Execution health, degradation, or capability boundary | `UNSUPPORTED`, `UNAVAILABLE`, `DEGRADED_INPUT`, `PARSE_REJECTED`, `TIMEOUT` | **No** | **No** |

## 2. Core Design Safeguards

1. **No Scalar Authenticity Percentage**: `verification-report.v1` explicitly bans any aggregate `authenticity_score` or `fake_probability` across heterogeneous evidence classes (`Rule 16`).
2. **Absence vs. Invalidity Separation**: `verification_status: ABSENT` (e.g., no C2PA manifest or no watermark) is strictly separated from `INVALID` (corrupted signature/hash mismatch) and `UNSUPPORTED`/`UNAVAILABLE` (unsupported format or missing optional model).
3. **Math vs. Trust Separation**: `CRYPTOGRAPHIC_FACT` records whether signature bytes verify against the embedded public key; `TRUST_POLICY_OBSERVATION` separately records whether that key chains to an authorized, non-revoked trust anchor.
4. **Mandatory Limitations Field**: Every `evidence.v1` record and `verification-report.v1` bundle requires `limitations[]` (`minItems: 1`) so downstream consumers cannot strip epistemic caveats silently.
