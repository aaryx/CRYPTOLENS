---
name: cryptolens-privacy-engineering
description: Use when auditing or designing local-only media processing, network-denial defaults, remote C2PA manifest fetching, OCSP/CRL leakage prevention, model caching, or metadata redaction in CRYPTOLENS.
license: MIT
compatibility: Local-first privacy engineering; applies to Rust CLI, Python research tools, and browser extension.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: privacy-engineering
---

# CRYPTOLENS Privacy Engineering

Guarantees local-first execution, zero default telemetry, explicit network denial by default, and protection against indirect media-inspection leakage.

## Scope Boundaries
- **In scope**: Zero-telemetry architecture, default-deny outbound networking, remote C2PA manifest URI (`c2pa.url`) opt-in boundaries, OCSP/CRL/AIA certificate fetch privacy, soft-binding lookup privacy risks, verified local model caching, forensic report EXIF/GPS/path redaction, and empirical network-silence testing.
- **Out of scope**: X.509 cryptographic path math (use `cryptolens-pki-trust-policy`) and browser CSP/MV3 manifest syntax (use `cryptolens-browser-security`).

## Required Prerequisites
- Explicit network policy mode (`strict_offline` default vs. `user_consented_fetch` for explicitly approved remote manifests/trust-lists).
- Threat awareness that **observing which hash or cert URL a user queries reveals what media they are inspecting**.

## Step-by-Step Workflow
1. **Enforce network-deny-by-default**: Prohibit outbound HTTP/DNS requests during media analysis unless the user explicitly opts in per-session or pre-fetches a signed trust bundle.
2. **Block hidden C2PA/PKI phone-home vectors**: Disable automatic fetching of remote C2PA manifests (`dcterms:provenance` / cloud manifest URIs), soft-binding API lookups, and AIA/OCSP/CRL URLs embedded in untrusted files.
3. **Redact sensitive local & media metadata**: Strip local filesystem paths, usernames, GPS coordinates, and raw EXIF identifiers from shareable evidence receipts unless explicitly retained for local custody logs.
4. **Harden model & trust-list caching**: Store downloaded models/trust lists in verified local caches with SHA-256 checks; never upload user media during model loading.
5. **Verify zero-network empirically**: Run CLI/extension verification under a local network monitor (`netstat`/packet/proxy intercept or isolated sandbox) confirming zero unexpected sockets or DNS queries.

## Security Considerations
- **SSRF & IP-tracking via untrusted media**: An adversary can craft a C2PA manifest pointing to `https://tracker.attacker.example/manifest/<unique-id>` or an OCSP URL inside a fake cert to deanonymize a journalist inspecting a leak.
- **Soft-binding query leakage**: Querying an external soft-binding registry exposes perceptual hashes of sensitive unpublished footage.

## Common Failure Cases
- **Silent AIA/OCSP fetches**: Using an off-the-shelf HTTP-enabled X.509 verifier that automatically resolves `AuthorityInfoAccess` URLs.
- **Unredacted receipt paths**: Embedding `C:\Users\<name>\Desktop\source_leak.jpg` inside exported JSON evidence reports.
- **Telemetry SDK bloat**: Pulling analytics or crash-reporting crates/npm packages into local verification binaries.

## Expected Output Format
- **Privacy Audit Record**: `component | network_default | remote_manifest_policy | oCSP_crl_policy | soft_binding_policy | metadata_redaction | zero_network_test_status`

## Validation Requirements
- Automated test confirming CLI/library verification succeeds with network disabled (`strict_offline`), emitting zero outbound connections and cleanly reporting `REVOCATION_UNCHECKED_OFFLINE` / `REMOTE_MANIFEST_SKIPPED_OFFLINE` where applicable.

## Authoritative Reference Index
- RFC 6960 / RFC 5280 privacy considerations (OCSP/AIA tracking).
- C2PA Technical Specification (Remote Manifests & Soft Bindings): https://spec.c2pa.org/
- CRYPTOLENS Permanent Operating Rule 11.

## Positive Activation Examples
- "Audit our C2PA + PKI pipeline to ensure untrusted JPEGs cannot trigger outbound OCSP or remote manifest requests."
- "Design a redaction profile for shareable JSON evidence reports."

## Negative Activation Examples
- "Build a Merkle inclusion proof in Rust." -> Use `cryptolens-spatial-integrity`.
- "Calculate p95 latency of ONNX CPU inference." -> Use `cryptolens-onnx-inference`.

## Cross-Skill Dependencies
- Pairs with: `cryptolens-pki-trust-policy`, `cryptolens-c2pa-provenance`, `cryptolens-browser-security`, `cryptolens-evidence-reporting`.
