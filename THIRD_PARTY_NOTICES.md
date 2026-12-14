# THIRD-PARTY NOTICES — CRYPTOLENS PRISM (`v0.3.0-preview`)

This file documents verified open-source software dependencies, model artifact licensing boundaries, and external codec policies applicable to CRYPTOLENS PRISM release distributions. See `LICENSE` and `NOTICE` for CRYPTOLENS authorship and project notices.

## 1. Core Rust Dependencies (Audited via `cargo deny check licenses`)

| Component | Version / Pin | License | Boundary & Role |
|---|---:|---|---|
| `c2pa` (Content Authenticity Initiative) | `0.92.5` (`rust_native_crypto`) | `Apache-2.0 OR MIT` | Native C2PA JPEG/PNG/BMFF parsing & research/local signing |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | User-facing CLI parsing (`cryptolens-cli`) |
| `p256` / `pkcs8` / `zeroize` | `0.14.0` / `0.10.2` / `1.9.2` | `Apache-2.0 OR MIT` | Local non-custodial ES256 attestation & encrypted PKCS#8 PEM handling |
| `image` | `0.25.10` (`png`, `jpeg`) | `MIT OR Apache-2.0` | Bounded local JPEG/PNG pixel decoding |
| `serde` / `serde_json` / `thiserror` / `sha2` / `hex` | Pinned in `Cargo.lock` | `MIT OR Apache-2.0` | Canonical JSON serialization & SHA-256 digests |
| `chrono` | `0.4.45` | `MIT OR Apache-2.0` | Timestamps (`RUSTSEC-2026-0543` advisory tracked unsuppressed) |
| `rsa` (transitive via `c2pa` / `c2pa_raw_crypto`) | `0.9.10` | `MIT OR Apache-2.0` | Disclosed unsuppressed `RUSTSEC-2023-0071`; private-key RSA signing avoided |

Full transitive license verification is enforced by `deny.toml` (`bans ok, licenses ok, sources ok`).

## 2. Browser / TypeScript Packaging

| Component | Version | License | Boundary & Role |
|---|---:|---|---|
| `onnxruntime-web` | `1.31.1` | `MIT` | Packaged offline inside `web/extension-dist/vendor/ort/` for worker inference |
| `cryptolens_wasm_probe` | Workspace WASM | `MIT OR Apache-2.0` | Compiled `wasm32-unknown-unknown` verification core |
| `playwright-core` / `typescript` | `1.66.0` / `7.0.2` | `Apache-2.0` | Dev/test automation only (never packaged into MV3 extension) |

## 3. Neural Model Weights (NOT Bundled in Git or Release Zips)

| Model | Code License | Weight License | Distribution Policy |
|---|---|---|---|
| **TrustMark Variant Q** | `MIT` | `MIT` | Opt-in local provisioning verified by `models/model-lock.json` SHA-256 |
| **SAFIRE** | Research/Custom (`model-licensing-register.md`) | Research/Optional | Opt-in external research verification; never bundled |
| **TruFor** | Research-Only Unaudited (`RESEARCH_ONLY_UNAUDITED`) | Non-commercial / Restricted | Never redistributed; rejected by default `cryptolens models provision` |

## 4. External Video Codecs

- Native CRYPTOLENS CLI and MV3 extension **never bundle FFmpeg or GPL/LGPL codecs**.
- Browser decoding uses Chrome WebCodecs exclusively on user-selected local files.
- Python research helpers only invoke an existing host `ffmpeg`/`ffprobe` binary without shell expansion and with `-protocol_whitelist file,pipe`.
