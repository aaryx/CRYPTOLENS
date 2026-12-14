# CRYPTOLENS PRISM Product Scope & Architecture (`M10-T03`)

**Date:** 2026-12-14  
**Target Maturity:** Installable Research-Preview Product (`v0.3.0-preview`)  

---

## 1. Authorized Product Surfaces (Six Integrated Surfaces)

1. **Shared Public Verification Core (`crates/cryptolens-engine` + `src/cryptolens_ref/product/`):** Unifies image (`JPEG`, `PNG`) and short-video (`MP4/H.264`) inspection, C2PA verification, offline trust evaluation, spatial/temporal commitments, bounded execution scheduling, cancellation, progress callbacks, report redaction, and canonical evidence bundle verification — strictly decoupled from `cryptolens-fixtures`.
2. **User-Facing Native CLI (`crates/cryptolens-cli`, binary `cryptolens`):** Dedicated `clap`-powered CLI exposing `inspect`, `verify`, `batch`, `capabilities`, `models`, `creator`, `report`, and `doctor` with semantic exit codes (`0/1/2/3/4/5/6`), bounded non-symlink recursion, stderr-only logs under `--json`, and HTML/CSV/bundle exports.
3. **Unified Versioned Schemas (`schemas/audit-report.v1.schema.json`, `schemas/evidence-bundle.v1.schema.json`):** Single product schema family unifying image and video evidence cards, warning tiers, unexamined intervals, `calibrated_video_score: null`, and explicit epistemic limitations.
4. **Chromium Manifest V3 Extension (`web/extension/` -> `web/extension-dist/`):** Toolbar popup + event service worker + persistent dedicated extension audit workspace reusing the shared `web/` WASM/WebCodecs TypeScript engine, minimal permissions (`activeTab`, `contextMenus`, `storage`), restrictive CSP (`'self'` + `'wasm-unsafe-eval'`), zero remote CDN scripts, and explicit user-authorized active-tab image retrieval (`FETCH_BLOCKED_BY_CORS` / screenshot disclosure).
5. **Explainable Visual Audit Workspace (`web/workspace.html` / `extension-dist/workspace.html`):** Tabbed workspace featuring five explainable evidence cards, warning-tier triage, synchronized zoom/opacity/overlay localization viewer, clickable `CHRONOS` video timeline, local model manager, trust inspection, and non-custodial creator workspace.
6. **Optional Local Creator Signing & Model Governance (`cryptolens creator`, `cryptolens models`):** Ordered 7-step local signing (optional watermark embedding + C2PA signing + self-verification -> non-overwriting output + receipt), zero plaintext key storage in extension, and explicit SHA-256-verified model provisioning.

## 2. Explicit Scope Exclusions & Unsupported Capabilities

| Excluded Capability | Policy Status | Rationale |
|---|---|---|
| Audio deepfake / voice-clone detection | **EXCLUDED** | Outside validated visual/container research scope (`has_audio_tracks` recorded as metadata only). |
| Cloud verification API / SaaS backend | **PROHIBITED** | Violates strictly local-first privacy architecture (Rule 11). |
| User accounts, blockchain registries, centralized DBs | **PROHIBITED** | No central custody or public ledger claims (`OfflineStrict` default). |
| WebP, APNG, AV1, HEVC, MKV, encrypted DRM/CENC, fragmented MP4 (`fMP4`) | **UNSUPPORTED** | Rejected deterministically with exit code `3` / `UNSUPPORTED` rather than best-effort misparsing. |
| Commercial redistribution of `TruFor` weights | **PROHIBITED** | Non-commercial research license; kept external and opt-in only. |
| Chrome Web Store publishing / stable production release certification | **EXCLUDED** | Research preview only due to unsuppressed `RUSTSEC-2023-0071` (`rsa 0.9.10`) and unverified discrete WebGPU. |
