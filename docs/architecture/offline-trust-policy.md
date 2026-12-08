# CRYPTOLENS Offline PKI & Trust Policy Architecture (`M02-T06`)

**Schema:** [trust-policy.v1.schema.json](../../schemas/trust-policy.v1.schema.json)  
**Implementation:** `crates/cryptolens-policy/src/trust_policy.rs`

## 1. Trust Profiles

| Profile | Intended Context | Can Emit `production_trusted = true`? | Handling Rules |
|---|---|---|---|
| `RESEARCH_ONLY_TEST` | Ephemeral `*.test` PKI & adversarial test corpus (`M02-T09`, `M02-T12`) | **NEVER (`false`)** | Even if anchor membership & signatures pass locally, `TrustAssessment.production_trusted` stays `false` and `policy_notes` disclose research-only status. |
| `EXPLICIT_USER_TRUST` | User-supplied PEM trust anchors pinned in offline mode | Conditional (requires anchor + EKU + validity + revocation / offline disclosure) | Requires explicit `trust_anchors_pem` and SHA-256 anchor pins; never falls back to OS/system certificate stores. |
| `STANDARD_ALIGNED` | Offline snapshot of official/approved trust lists | Conditional | Strictly bound to `max_trust_list_age_days` (`1..=365`); stale stores downgrade to `TrustStatus::Unknown` (`UNTRUSTED_SIGNER`). |

## 2. Independent Verification Dimensions

1. **Signature Math vs. Path Validation:** Separated unconditionally (`signature_math_valid` vs `path_valid_to_anchor`).
2. **X.509 Profile Constraints (`RFC 5280` / C2PA):** Checks `KeyUsage` (`digitalSignature`) and `ExtendedKeyUsage` (`1.3.6.1.5.5.7.3.4` / `1.3.6.1.5.5.7.3.36`).
3. **Temporal Validity & `RFC 3161` TSA:** Unauthenticated `signingTime` never rescues expired certs (`has_trusted_signing_time && timestamp_status == VerifiedTrusted` required).
4. **Revocation Honesty (`RFC 6960`):** Offline mode never calls live OCSP/AIA endpoints; missing OCSP staples remain `TRUSTED_OFFLINE_UNCHECKED`.
5. **Policy Identity:** Every `TrustPolicyConfig` computes a deterministic `policy_digest_sha256` (`sha256:<hex>`) embedded in assessments and receipts.
