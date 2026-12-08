---
name: cryptolens-applied-cryptography
description: Use when designing, reviewing, or testing cryptographic protocols, hash constructions, digital signatures, domain separation, canonical serialization, or key management in CRYPTOLENS.
license: MIT
compatibility: Analytical & test-vector guidance; pairs with Rust crypto crates and Wycheproof test vectors.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: applied-cryptography
---

# CRYPTOLENS Applied Cryptography

Enforces sound cryptographic engineering: standard vetted primitives only, explicit domain separation, canonical encoding, algorithm agility, and known-answer test validation.

## Scope Boundaries
- **In scope**: Protocol design review, collision-resistant hashing (SHA-256/SHA-512/BLAKE3), digital signatures (Ed25519, ECDSA P-256/P-384, RSA-PSS), domain separation tags, canonical serialization (deterministic CBOR/JSON), key lifecycle, algorithm agility, Wycheproof/KAT test vectors, and constant-time requirements.
- **Out of scope**: Inventing new cryptographic primitives (strictly prohibited), X.509/OCSP policy logic (use `cryptolens-pki-trust-policy`), and C2PA manifest semantics (use `cryptolens-c2pa-provenance`).

## Required Prerequisites
- Written security goal and adversary model for every protocol artifact.
- Audited, standard cryptographic libraries (e.g., RustCrypto / `ring` / `aws-lc-rs` / `ed25519-dalek` / `sha2` / `blake3`), never custom homegrown implementations.

## Step-by-Step Workflow
1. **State formal security properties**: Define exact guarantees (e.g., EUF-CMA for signatures, second-preimage/collision resistance for Merkle leaves/nodes, context binding).
2. **Select vetted primitives & agility**: Bind every hash, signature, and proof structure to explicit versioned algorithm identifiers; forbid silent algorithm downgrade or `"none"`.
3. **Enforce domain separation**: Prefix distinct cryptographic contexts (e.g., Merkle leaf vs internal node vs header metadata vs evidence receipt) with unique, length-delimited domain tags (`0x00 || ...` vs `0x01 || ...`) to prevent second-preimage and cross-protocol attacks.
4. **Mandate canonical serialization**: Require unambiguous, deterministic byte representations (e.g., RFC 8949 deterministic CBOR or length-prefixed binary framing) before hashing or signing; reject ambiguous JSON key ordering or non-canonical DER.
5. **Review key & randomness hygiene**: Verify CSPRNG usage, key zeroization (`zeroize`), and separation of test keys from production trust anchors.
6. **Verify constant-time & edge cases**: Apply `constant-time-analysis` and Wycheproof test vectors (`C2SP/wycheproof`) for any key-bearing or signature-checking path (rejecting malleable signatures, high-S ECDSA, small-subgroup points).

## Security Considerations
- **Never invent production cryptographic primitives** (Rule 10).
- **Signature malleability**: Enforce canonical low-S / strict Ed25519 checks if signatures are hashed or deduplicated.
- **Length-extension & framing**: Avoid raw `H(a || b)` over variable-length fields without explicit framing or domain tags.

## Common Failure Cases
- **Leaf/node ambiguity in Merkle trees**: Hashing 64-byte leaf data identically to 64-byte internal child concatenations (`H(L || R)`), allowing second-preimage confusion.
- **Unbound metadata**: Hashing raw pixels without binding width, height, color space, orientation, and tile index into the signed commitment.
- **Non-canonical CBOR/ASN.1**: Accepting duplicate map keys or non-minimal integers in signed claims.
- **Algorithm confusion**: Trusting an attacker-supplied `alg` header without pinning allowed suites per trust profile.

## Expected Output Format
- **Protocol Review Record**: `component | security_property | primitives_and_algs | domain_separation_tags | canonical_encoding | kat_wycheproof_coverage | residual_risks`

## Validation Requirements
- Pass Known-Answer Tests (NIST CAVP / RFC test vectors) and Wycheproof edge-case vectors (`wycheproof` skill).
- Pass property-based tests for serialization round-tripping and domain-tag collision freedom (`property-based-testing`).

## Authoritative Reference Index
- RFC 8949 (CBOR Deterministic Encoding), RFC 8032 (Ed25519), FIPS 180-4 / 186-5.
- C2SP Wycheproof: https://github.com/C2SP/wycheproof
- Trail of Bits skills: `sharp-edges`, `constant-time-analysis`, `wycheproof`.

## Positive Activation Examples
- "Review our binary framing and domain separation tags for signed forensic receipts."
- "Verify whether our ECDSA verification rejects malleable high-S signatures."

## Negative Activation Examples
- "Explain why TruFor's Noiseprint++ highlights JPEG boundaries." -> Use `cryptolens-image-forensics`.
- "Configure Chrome MV3 CSP headers for WASM loading." -> Use `cryptolens-browser-security`.

## Cross-Skill Dependencies
- Requires: `sharp-edges`, `constant-time-analysis`, `wycheproof`, `property-based-testing`.
- Supports: `cryptolens-spatial-integrity`, `cryptolens-c2pa-provenance`, `cryptolens-evidence-reporting`.
