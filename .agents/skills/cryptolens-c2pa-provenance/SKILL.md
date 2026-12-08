---
name: cryptolens-c2pa-provenance
description: Use when inspecting, parsing, designing, or evaluating C2PA Content Credentials, JUMBF boxes, hard/soft bindings, ingredient chains, or AI-generation assertions in CRYPTOLENS.
license: MIT
compatibility: Requires c2patool or c2pa-rs/c2pa-js for execution; analytical guidance works offline.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: cryptographic-provenance
---

# CRYPTOLENS C2PA Provenance

Guides rigorous analysis and implementation of Coalition for Content Provenance and Authenticity (C2PA) manifest validation, binding verification, and specification-version awareness.

## Scope Boundaries
- **In scope**: JUMBF box structure (`c2pa` superbox), CBOR claims/assertions, hard bindings (`c2pa.hash.data`, `c2pa.hash.bmff.*`), soft bindings (`c2pa.soft_binding`), ingredient trees, `c2pa.actions` / generative AI assertions, missing-manifest semantics, and spec-version deltas (v1.x vs v2.1/v2.2/v2.3+).
- **Out of scope**: X.509 path construction, OCSP/CRL revocation policy, and RFC 3161 TSA policy details (use `cryptolens-pki-trust-policy`), or passive pixel forensics when manifests are absent (use `cryptolens-image-forensics`).

## Required Prerequisites
- Exact target C2PA specification version (e.g., C2PA v2.1, v2.2, v2.3) and SDK version (`c2pa-rs`, `c2patool`, `c2pa-js`).
- Read-only handling of untrusted JUMBF payloads (pair with `cryptolens-media-parser-security`).

## Step-by-Step Workflow
1. **Extract & bound JUMBF**: Inspect container box offsets without trusting declared lengths; enforce size and recursion limits.
2. **Identify spec & claim version**: Parse the active `c2pa.claim` / `c2pa.claim.v2` version, generator (`claim_generator_info`), and signature structure (COSE_Sign1).
3. **Verify cryptographic claim & hard bindings**: Recompute asset byte-range / BMFF box hashes (`c2pa.hash.data` / `c2pa.hash.bmff.v2` / `v3`) and verify COSE signature over the claim structure.
4. **Trace ingredient lineage**: Recursively inspect `c2pa.ingredient` / `c2pa.ingredient.v2` / `v3` relationships, distinguishing `parentOf` vs `componentOf` and checking whether ingredients themselves passed validation at signing time (`validation_status`).
5. **Inspect assertions & AI disclosures**: Evaluate `c2pa.actions` (`digitalCapture`, `trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`) without treating self-asserted actions from untrusted signers as ground truth.
6. **Evaluate soft bindings & missing manifests**: Treat a missing manifest as `ABSENT_PROVENANCE` (never as evidence of tampering); treat soft-binding lookups as probabilistic recovery hints requiring separate validation.
7. **Cross-check known vulnerabilities**: Compare inspected spec/SDK version against findings in Golaszewski et al. (2026) (e.g., timestamp agreement, validator consistency, trust-list gaps) and verify whether newer spec revisions (v2.2/v2.3 `trustListURI`) mitigate them.

## Security Considerations
- A valid COSE signature only proves the holder of the signing key signed that claim; compromised keys or maliciously registered signers can sign manipulated media ("legitimately re-signed manipulated content").
- Stripping metadata removes C2PA manifests completely; validators must never emit "authentic" or "tampered" solely from manifest absence.
- Unbounded JUMBF recursion or malformed BMFF `iloc`/`mdat` exclusions can cause parser DoS or hash-exclusion bypasses (verify exclusion ranges cover only manifest box!).

## Common Failure Cases
- **Exclusion-range bypass**: Hash exclusion spans outside the `c2pa` JUMBF superbox allow unauthenticated pixel/payload modification.
- **Validator discrepancy**: Divergent validation outcomes across `c2patool`, `c2pa-rs`, and browser `c2pa-js` on edge-case manifests.
- **Unverified ingredient trust**: Accepting an outer signature without surfacing `ingredientDeltas` or failed inner ingredient validation codes.
- **Stale vulnerability attribution**: Assuming flaws documented against an earlier C2PA draft automatically apply (or are fixed) in v2.3 without checking spec text.

## Expected Output Format
- **C2PA Inspection Report**: `manifest_present | spec_version | active_claim_hash_valid | signature_math_valid | signer_trust_status | hard_binding_status | ingredient_chain_summary | ai_assertions | validation_codes | uncertainty_notes`

## Validation Requirements
- Test against official C2PA sample assets (`contentauth/c2pa-rs` fixtures) and negative fixtures (corrupted claim bytes, truncated JUMBF, invalid exclusion offsets, stripped manifest).
- Explicitly verify both positive and negative validation status codes.

## Authoritative Reference Index
- C2PA Technical Specification: https://spec.c2pa.org/
- `contentauth/c2pa-rs`: https://github.com/contentauth/c2pa-rs
- `contentauth/c2patool`: https://github.com/contentauth/c2patool
- `contentauth/c2pa-js`: https://github.com/contentauth/c2pa-js
- CAI Soft Binding API: https://developer.adobe.com/cai-soft-binding-api/
- Golaszewski et al. (2026), IACR ePrint 2026/804 & arXiv:2604.24890.

## Positive Activation Examples
- "Validate the JUMBF manifest and hard-binding hash exclusions on this signed JPEG."
- "Compare C2PA v2.2 vs v2.3 trustListURI semantics against ePrint 2026/804 findings."

## Negative Activation Examples
- "Check whether the X.509 intermediate CA uses SHA-1 or has an expired OCSP staple." -> Use `cryptolens-pki-trust-policy`.
- "Localize spliced pixels in an unsigned PNG." -> Use `cryptolens-tamper-localization`.

## Cross-Skill Dependencies
- Requires: `cryptolens-pki-trust-policy`, `cryptolens-media-parser-security`, `cryptolens-research-integrity`.
- Pairs with: `rust-best-practices`, `property-based-testing`, `cryptolens-evidence-fusion`.
