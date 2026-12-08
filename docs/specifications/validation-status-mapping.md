# CRYPTOLENS Validation Status Mapping Specification (`M02-T05`)

**SDK Baseline:** `c2pa = "0.92.5"` (`src/validation_results.rs`, `src/validation_status.rs`)  
**Principle:** Unknown or unrecognized validation codes NEVER map silently to `VALID` (fail-closed `VerificationStatus::Unsupported` or `Indeterminate`).

| Raw C2PA Validation Code (`StatusCodes`) | C2PA Layer | CRYPTOLENS Normalized Class | Normalized Verification Status | Trust Status Implication |
|---|---|---|---|---|
| `claimSignature.validated` | Claim Signature | `CRYPTOGRAPHIC_FACT` | `VALID` (signature math) | Does not imply anchor trust |
| `claimSignature.mismatch` / `claimSignature.missing` | Claim Signature | `CRYPTOGRAPHIC_FACT` | `INVALID` | `UNTRUSTED` |
| `assertion.dataHash.match` / `assertion.bmffHash.match` / `assertion.boxesHash.match` / `assertion.collectionHash.match` / `assertion.hashedURI.match` / `assertion.accessible` | Hard Binding / Assertion Integrity | `CRYPTOGRAPHIC_FACT` | `VALID` | None |
| `assertion.dataHash.additionalExclusions` / `assertion.bmffHash.additionalExclusions` / `assertion.boxesHash.additionalExclusions` | Hard Binding Warning | `CRYPTOGRAPHIC_FACT` | `VALID` (with exclusion limitation note) | Flagged in warnings |
| `assertion.dataHash.mismatch` / `assertion.bmffHash.mismatch` / `assertion.boxesHash.mismatch` / `assertion.collectionHash.mismatch` / `assertion.hashedURI.mismatch` / `claim.hardBindings.missing` / `assertion.multipleHardBindings` / `assertion.hardBinding.redacted` / `assertion.outsideManifest` / `assertion.undeclared` / `assertion.notRedacted` / `ingredient.hashedURI.mismatch` | Hard Binding / Assertion Tamper | `CRYPTOGRAPHIC_FACT` | `INVALID` (`HARD_BINDING_BROKEN`) | Failure strictly dominates clean passive hints |
| `claim.malformed` / `claim.missing` / `claim.multiple` / `claim.required.missing` / `claim.cbor.invalid` / `assertion.cbor.invalid` / `assertion.json.invalid` / `assertion.required.missing` / `assertion.missing` / `manifest.compressed.invalid` / `manifest.update.invalid` / `manifest.update.wrongParents` / `manifest.multipleParents` | Manifest Structure | `CRYPTOGRAPHIC_FACT` | `FAILED` (`MALFORMED_MANIFEST`) | `NOT_APPLICABLE` |
| `signingCredential.trusted` | PKI Anchor Path | `TRUST_POLICY_OBSERVATION` | `VALID` (if revocation verified) / `INDETERMINATE` (if OCSP skipped) | Subject to trust profile (`RESEARCH_ONLY_TEST` vs user) |
| `signingCredential.untrusted` / `signingCredential.invalid` | PKI Anchor Path | `TRUST_POLICY_OBSERVATION` | `INVALID` | `UNTRUSTED` |
| `signingCredential.ocsp.notRevoked` | Revocation | `TRUST_POLICY_OBSERVATION` | `VALID` | Supports `TRUSTED_VERIFIED` |
| `signingCredential.ocsp.revoked` | Revocation | `TRUST_POLICY_OBSERVATION` | `INVALID` | `REVOKED` (`INVALID_PROVENANCE`) |
| `signingCredential.ocsp.skipped` / `signingCredential.ocsp.inaccessible` / `signingCredential.ocsp.unknown` | Revocation Offline/Gap | `TRUST_POLICY_OBSERVATION` | `INDETERMINATE` | Never upgraded above `TRUSTED_OFFLINE_UNCHECKED` |
| `signingCredential.expired` / `claimSignature.outsideValidity` | Certificate Validity | `TRUST_POLICY_OBSERVATION` | `INVALID` (unless valid TSA covers) | `EXPIRED` |
| `claimSignature.insideValidity` / `timeOfSigning.insideValidity` | Validity Period | `TRUST_POLICY_OBSERVATION` | `VALID` | Does not verify anchor |
| `timeStamp.trusted` / `timeStamp.validated` | RFC 3161 TSA | `TRUST_POLICY_OBSERVATION` | `VALID` | Supports pre-expiry rescue |
| `timeStamp.mismatch` / `timeStamp.malformed` / `timeStamp.outsideValidity` / `timeStamp.untrusted` | RFC 3161 TSA Failure | `TRUST_POLICY_OBSERVATION` | `INVALID` (even if SDK lists as informational) | Blocks TSA expiry rescue |
| `algorithm.unsupported` / `algorithm.deprecated` | Crypto Agility | `CRYPTOGRAPHIC_FACT` | `UNSUPPORTED` | `NOT_APPLICABLE` |
| `manifest.inaccessible` / `assertion.inaccessible` / `ingredient.manifest.missing` | Remote / Unavailable | `CRYPTOGRAPHIC_FACT` | `UNAVAILABLE` | No network fetch offline |
| `ingredient.manifest.validated` / `ingredient.claimSignature.validated` / `ingredient.unknownProvenance` | Ingredient Graph | `SIGNER_ASSERTION` | `VALID` / `INDETERMINATE` | Logged inside `ProvenanceGraph` |
| *Any unrecognized or future code (`*`)* | Forward-Compatibility | `CRYPTOGRAPHIC_FACT` | **`UNSUPPORTED`** (fail-closed) | Never coerced to `VALID` |
