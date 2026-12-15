# CRYPTOLENS Security Policy

## Scope & Current Research Status

CRYPTOLENS has completed **Missions 00–11 (`BASTION`, `v0.3.0-preview`)** as a hardened open-source, research-preview media verification product spanning a `#![forbid(unsafe_code)]` Rust engine (`cryptolens-engine`), native offline CLI (`cryptolens`), Chromium Manifest V3 extension + Web Worker workspace (`web/`), and the Python reference engine (`cryptolens-ref`). **No commercial certification, Chrome Web Store approval, or external third-party audit is claimed.**

## Core Security Principles

1. **Untrusted Input Assumption**: All media files (JPEG, PNG, WebP, MP4/MOV), JUMBF boxes, X.509 certificates, and model artifacts are treated as potentially adversarial.
2. **Bounded Parsing**: Media ingestion enforces strict file size, pixel count, decompression ratio, container box depth, and execution limits (`cryptolens-media-parser-security`).
3. **Zero Default Network Leakage**: Media verification operates strictly offline by default (`strict_offline`). Automatic fetching of remote C2PA manifest URIs, OCSP/CRL/AIA endpoints, or external soft-binding registries is prohibited without explicit opt-in (`cryptolens-privacy-engineering`).
4. **Safe Deserialization (`CWE-502`)**: Untrusted PyTorch/pickle checkpoints (`.pt`/`.pth`) are banned from runtime inference paths. Runtime inference uses inspected `.onnx` / `.safetensors` artifacts with SHA-256 verification (`models/model-lock.json`).
5. **Signed Binding Enforcement (`SEC-M05-01`)**: Watermark-recovered provenance registry lookups require cryptographic agreement between the decoded locator and the active manifest's signed `c2pa.soft-binding` assertion.
6. **Test Key Isolation**: Benchmark and adversarial fixtures use strictly isolated `*.test` certificates never trusted by explicit user or production trust policies.
7. **Transparent Advisory Disclosure**: Unresolved transitive advisories (`RUSTSEC-2023-0071` in `rsa`, `RUSTSEC-2026-0543` in `chrono`, `RUSTSEC-2024-0370` in `proc-macro-error`) remain unsuppressed in `deny.toml` and CI security audits.

## Reporting a Vulnerability

Please report suspected security defects privately via GitHub **Security Advisories** (`https://github.com/aaryx/CRYPTOLENS/security/advisories/new`) or by opening a minimal non-exploit coordination issue requesting private contact with `@aaryx`. Do not publish unpatched exploits, private media, or credentials in public issues or pull requests.

## Prohibited Actions

- No scanning, probing, or attacking public endpoints, CAs, or third-party platforms.
- No committing private keys, credentials, API tokens, or restricted third-party datasets/weights to version control.
