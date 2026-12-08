# CRYPTOLENS Security Policy

## Scope & Security Posture

CRYPTOLENS is currently in **Mission 00** (research foundation and feasibility verification). No production CLI, library, or browser extension has been released.

## Core Security Principles

1. **Untrusted Input Assumption**: All media files (JPEG, PNG, WebP, MP4/MOV), JUMBF boxes, X.509 certificates, and model artifacts are treated as potentially adversarial.
2. **Bounded Parsing**: Media ingestion enforces strict file size, pixel count, decompression ratio, container box depth, and execution time limits (`cryptolens-media-parser-security`).
3. **Zero Default Network Leakage**: Media verification must operate offline by default. Automatic fetching of remote C2PA manifest URIs, OCSP/CRL/AIA endpoints, or external soft-binding registries is prohibited without explicit user opt-in (`cryptolens-privacy-engineering`).
4. **Safe Deserialization**: Untrusted PyTorch/pickle checkpoints (`.pt`/`.pth`) are banned from runtime inference paths (`CWE-502`). Reviewed inference targets `.onnx` or `.safetensors` with pinned SHA-256 digests (`cryptolens-model-governance`).
5. **Test Key Isolation**: Mission 00 and benchmark fixtures use strictly marked non-production test keys (`*.test`) never trusted by production PKI policies.
6. **Skill Supply-Chain Control**: Upstream agent skills are pinned by exact commit SHA, inspected for scripts and prompt-injection risks, and hash-locked in `skills.lock.json`.

## Prohibited Actions

- No unauthorized scanning, probing, or attacking of public endpoints, certificate authorities, or third-party platforms.
- No committing private keys, credentials, API tokens, or raw third-party datasets to version control.
