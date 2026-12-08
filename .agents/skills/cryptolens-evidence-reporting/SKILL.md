---
name: cryptolens-evidence-reporting
description: Use when designing evidence schemas, signed forensic receipts, artifact hash records, trust-policy version stamps, or uncertainty-preserving verification reports in CRYPTOLENS.
license: MIT
compatibility: Local JSON/JSON-LD/CBOR schema & receipt verification; requires no network access.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: forensic-reporting
---

# CRYPTOLENS Evidence Reporting

Defines machine-verifiable, human-interpretable evidence bundles and signed receipts that preserve raw observations, tool/model versions, and explicit epistemic limits.

## Scope Boundaries
- **In scope**: Evidence JSON schema design, artifact cryptographic digests (SHA-256/BLAKE3), analysis timestamps, tool/runtime/model/trust-policy version pinning, signed local receipts, separation of raw observations from fused conclusions, and non-overclaiming disclosures.
- **Out of scope**: Making legal admissibility, chain-of-custody certification, or courtroom/regulatory compliance claims (explicitly prohibited), and computing fusion policies (use `cryptolens-evidence-fusion`).

## Required Prerequisites
- Schema-validated outputs from individual modules (`cryptolens-c2pa-provenance`, `cryptolens-spatial-integrity`, `cryptolens-watermarking`, `cryptolens-tamper-localization`, `cryptolens-evidence-fusion`).
- Privacy redaction rules (`cryptolens-privacy-engineering`) applied before export.

## Step-by-Step Workflow
1. **Pin subject artifact identity**: Record SHA-256 (and optional file size, MIME/magic format, pixel dimensions) of the exact analyzed input artifact.
2. **Pin analyzer provenance**: Record CRYPTOLENS engine version, git commit, active trust-policy version, model IDs + SHA-256 hashes, execution provider, and network mode (`offline_strict` vs `online`).
3. **Separate observations from conclusions**: Store per-modality raw observations (e.g., `c2pa.validation_codes`, `pki.revocation_status`, `spatial.modified_tiles`, `passive.map_digest`, `passive.calibration_ece`) in a distinct `observations` section separate from `fused_assessment`.
4. **Embed explicit disclaimers & limits**: Include structured `limitations[]` (e.g., `NO_TRUTHFULNESS_GUARANTEE`, `OFFLINE_REVOCATION_UNCHECKED`, `STATISTICAL_NOT_PROOF`) directly in the schema so downstream consumers cannot strip context silently.
5. **Sign receipt for bundle integrity**: Canonicalize receipt JSON (RFC 8785 JCS or deterministic CBOR) and optionally sign with a user/tool attestation key solely to verify **report integrity** (that the receipt wasn't altered after generation), never representing legal certification.
6. **Verify bundle schema & round-trip**: Validate every generated report against JSON Schema before saving or displaying.

## Security Considerations
- **Receipt-as-truth confusion**: Users may mistake a "signed CRYPTOLENS receipt" for proof that the *media itself* is authentic; the receipt signature attests only that *this tool produced this analysis on this input hash at this time*.
- **Metadata injection in reports**: Escape/validate untrusted strings extracted from media before writing report HTML/PDF views.

## Common Failure Cases
- **Conflating observations and conclusions**: Saving only `"verdict": "FAKE (82%)"` without raw C2PA codes, thresholds, or degraded-input flags.
- **Missing version stamps**: Reporting model scores without recording model SHA-256 or trust-list snapshot timestamp.
- **Overstated legal claims**: Using phrases like "forensically certified" or "court-admissible proof".

## Expected Output Format
- **Evidence Bundle Schema**: `schema_version | subject_artifact | analyzer_environment | policy_versions | observations_by_modality | fused_assessment | explicit_limitations | receipt_integrity_signature_optional`

## Validation Requirements
- JSON Schema validation test on every sample receipt + signature round-trip verification test (valid receipt passes, 1-byte tampered receipt fails).

## Authoritative Reference Index
- RFC 8785 (JSON Canonicalization Scheme - JCS).
- NISTIR 8354 / SWGDE digital evidence reporting principles (informational reference only; no legal certification claimed).
- CRYPTOLENS Permanent Operating Rules 4, 6, 8, 19.

## Positive Activation Examples
- "Design the JSON Schema for CRYPTOLENS evidence bundles separating observations from fused conclusions."
- "Add canonicalization and receipt-integrity verification to our CLI report output."

## Negative Activation Examples
- "Decide how conflicting C2PA and TruFor signals combine." -> Use `cryptolens-evidence-fusion`.
- "Validate X.509 OCSP staple freshness." -> Use `cryptolens-pki-trust-policy`.

## Cross-Skill Dependencies
- Consumes: `cryptolens-evidence-fusion`, `cryptolens-privacy-engineering`, `cryptolens-applied-cryptography`, `cryptolens-reproducibility`.
