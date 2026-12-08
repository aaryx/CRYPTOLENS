---
name: cryptolens-pki-trust-policy
description: Use when evaluating X.509 certificate chains, trust anchors, OCSP/CRL revocation, RFC 3161 timestamps, offline validation limits, or C2PA trust-list freshness in CRYPTOLENS.
license: MIT
compatibility: Offline policy analysis needs no network; live OCSP/CRL checks conflict with strict offline privacy mode.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: pki-trust
---

# CRYPTOLENS PKI Trust Policy

Separates mathematical signature verification from real-world signer trust, enforcing RFC 5280, RFC 6960, RFC 3161, and C2PA trust-policy semantics.

## Scope Boundaries
- **In scope**: X.509 path building and validation (RFC 5280), EKU/key-usage constraints, OCSP (RFC 6960) & CRL revocation semantics, RFC 3161 trusted timestamps, C2PA trust-list freshness (`trustListURI`), offline/air-gapped validation limits, and compromised signing-key scenarios.
- **Out of scope**: JUMBF/CBOR manifest parsing (use `cryptolens-c2pa-provenance`), primitive selection or constant-time arithmetic (use `cryptolens-applied-cryptography`), and network telemetry architecture (use `cryptolens-privacy-engineering`).

## Required Prerequisites
- Explicit trust-store policy (embedded/pinned trust list version, allowed EKUs, clock-skew tolerance, revocation fail-open vs fail-closed policy).
- Explicit network mode (`offline_strict` vs `cached_trust_bundle` vs `online_revocation_allowed`).

## Step-by-Step Workflow
1. **Separate math from trust**: Record `signature_math_valid` (cryptographic check against embedded leaf public key) independently from `signer_trusted` (validated path to an authorized trust anchor).
2. **Build and validate X.509 path (RFC 5280)**: Verify signatures, validity intervals, Basic Constraints (`cA=TRUE`, `pathLenConstraint`), Key Usage (`digitalSignature`), Extended Key Usage (e.g., `id-kp-documentSigning` / C2PA profile), and Name Constraints.
3. **Evaluate temporal validity & RFC 3161 timestamps**: Distinguish signing time from current verification time; verify TSA certificate chain and `MessageImprint` over the signature value before accepting post-expiry signatures.
4. **Assess revocation status (RFC 6960 / CRL)**: Check embedded OCSP staples / CRLs first; if absent and offline mode is active, record `REVOCATION_UNCHECKED_OFFLINE` rather than assuming `NOT_REVOKED`.
5. **Check trust-list freshness**: Record trust-list version, issuance timestamp, and staleness window; flag stale trust lists explicitly.
6. **Handle key compromise & unknown anchors**: Treat self-signed or unrecognized-anchor certificates as `UNTRUSTED_SIGNER`, never as `VERIFIED_AUTHENTIC`.

## Security Considerations
- **Privacy leak via live OCSP/AIA**: Fetching OCSP or CRL URLs embedded in untrusted certificates reveals which media file a user is inspecting and enables SSRF. In local-first privacy mode, prohibit automatic outbound certificate fetches (`cryptolens-privacy-engineering`).
- **Compromised key window**: Without fresh revocation and valid RFC 3161 timestamping prior to `revocationDate`, a compromised key can backdate forged media.
- **Timestamp disagreement**: Unauthenticated `signingTime` headers inside COSE protected headers are attacker-controlled and must never substitute for an RFC 3161 TSA token.

## Common Failure Cases
- **Conflating valid signature with trusted signer**: Reporting "Verified" for an arbitrary self-signed cert.
- **Fail-open revocation**: Treating an unreachable OCSP responder or missing staple as `GOOD`.
- **Missing EKU enforcement**: Accepting a TLS server cert or general CA cert for media signing.
- **Stale trust anchors**: Validating against an outdated trust list after a CA compromise or removal.

## Expected Output Format
- **Trust Policy Verdict**: `signature_math_valid | path_valid_to_anchor | anchor_id | trust_list_version | timestamp_status (VERIFIED_TSA / SELF_ASSERTED_ONLY / ABSENT) | revocation_status (GOOD_STAPLED / REVOKED / UNKNOWN_OFFLINE) | final_trust_classification | policy_notes`

## Validation Requirements
- Test against RFC 5280 edge cases (expired leaf with valid pre-expiry TSA, expired leaf without TSA, wrong EKU, `pathLenConstraint` violation, revoked leaf, unknown root, malformed ASN.1).
- Document exact offline-mode degradation behavior.

## Authoritative Reference Index
- RFC 5280: Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile.
- RFC 6960: X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP.
- RFC 3161: Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP).
- C2PA Technical Specification (Trust Model & Certificate Profile): https://spec.c2pa.org/
- Golaszewski et al. (2026), IACR ePrint 2026/804.

## Positive Activation Examples
- "Define the offline revocation policy when a C2PA manifest lacks an embedded OCSP staple."
- "Verify whether an expired signing certificate with a valid RFC 3161 timestamp should pass."

## Negative Activation Examples
- "Compute a Merkle inclusion proof over 64x64 pixel tiles." -> Use `cryptolens-spatial-integrity`.
- "Audit Rust code for non-constant-time ECDSA scalar multiplication." -> Use `constant-time-analysis`.

## Cross-Skill Dependencies
- Requires: `cryptolens-applied-cryptography`, `cryptolens-privacy-engineering`.
- Feeds into: `cryptolens-c2pa-provenance`, `cryptolens-evidence-fusion`, `cryptolens-evidence-reporting`.
