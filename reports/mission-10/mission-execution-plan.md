# CRYPTOLENS — Mission 10 (`PRISM`) Execution Plan

**Mission Codename:** `PRISM` — *Production-Oriented Product Integration, Manifest V3 Browser Extension, Native CLI, Secure Creator Signing & Explainable Media Audit Workspace*  
**Workspace:** `D:\Project\CRYPTOLENS`  
**Base Commit:** `ed333c1584869a1a7bf812d17e1b7dbb4e311ea4` (`main` == `origin/main`)  
**Release Target:** Installable research-preview product (`v0.3.0-preview`) — never represented as unconditional production certification or forensic infallibility.  

---

## Global Invariants

1. **Preserve Research Integrity:** Mission 07 (`1,140` image assets) & Mission 09 (`240` video clips) sealed manifests, thresholds, and negative findings remain untouched.
2. **Epistemic Hygiene (Permanent Rules 6–9, 16):** Never compute an AI-generated probability percentage across incompatible modalities, keep `calibrated_video_score: null`, separate cryptographic facts from proactive watermarks and classical/passive heuristics.
3. **Zero Central Skill Mutation:** `D:\Project\Skills` remains untouched (`0` modifications).
4. **No Suppressed Security Advisories:** `RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, and `RUSTSEC-2024-0370` remain unsuppressed in `deny.toml` and `security.yml`.
5. **Strict Local-First Execution:** Default `OfflineStrict` mode makes `0` external network connections; any user-triggered webpage image fetch or model provisioning requires explicit user approval and is cleanly accounted outside analysis-time network checks.

---

## Phase Architecture & Execution Tracks

- **Phase A (`M10-T01`–`T03`):** Skill governance, baseline audit (`830` tests, `71` skills), frozen product scope (6 surfaces; explicit exclusion of audio deepfake, cloud verification, user accounts, blockchain, centralized DBs).
- **Phase B (`M10-T04`–`T05`):** New pure-Rust `#![forbid(unsafe_code)]` crate `crates/cryptolens-engine/` + `schemas/audit-report.v1.schema.json` + `schemas/evidence-bundle.v1.schema.json` + Python mirror `src/cryptolens_ref/product/` unifying image & video inspection, bounded execution, progress/cancellation hooks, redaction, and signed/unsigned bundle receipts without duplicating core provenance or fusion math.
- **Phase C (`M10-T06`–`T09`):** User-facing Rust binary `crates/cryptolens-cli/` (`cryptolens`) using `clap` v4 (`inspect`, `verify`, `batch`, `capabilities`, `models`, `creator`, `report`, `doctor`) with typed exit codes (`0/1/2/3/4/5/6`), bounded non-symlink recursive batching, secret-sanitized diagnostics, leaving `cryptolens-fixtures` solely as the internal differential/research oracle.
- **Phase D–E (`M10-T10`–`T20`):** Unified `web/` TypeScript workspace (`workspace.html`, worker-isolated WASM + WebCodecs) + Chromium Manifest V3 extension (`web/extension/` -> packaged `web/extension-dist/`), minimal permissions (`activeTab`, `contextMenus`, `storage` — ZERO `<all_urls>`, ZERO `cookies`, ZERO persistent content scripts), restrictive CSP (`'self'` + `'wasm-unsafe-eval'`), 5 explainable evidence cards, warning-tier separation, synchronized zoomed/rotated spatial/forensic heatmap viewer, clickable `CHRONOS` video timeline, and browser-honest Creator tab (local WebCrypto bundle signing + CLI signing command builder for C2PA keys).
- **Phase F–H (`M10-T21`–`T30`):** Hardened local creator signing workflow (`sign_creator_package` in `cryptolens-engine` + TrustMark `Q` watermark + post-signing transforms + receipt signing), local model provisioning/SHA-256 verification (`trustmark-q-*`, optional opt-in `safire-v1`, excluded `trufor-research-v1`, revised `M09-T15` phrasing), trust-policy inspection, portable redacted JSON/HTML/CSV/bundle exports, and cross-surface CLI/Browser/Python parity.
- **Phase I–K (`M10-T31`–`T40`):** MV3 extension threat model + E2E Playwright Chromium test suite loading actual unpacked `extension-dist/`, offline socket/CSP privacy validation, adversarial/security mutant campaign, release packaging (`dist/` CLI + Chromium ZIP + checksums + SBOM + notices), clean-env CLI installation test, CI extensions + final-commit `fuzz.yml` dispatch, and honest self-review (`independent-review.md`).
- **Phase L–M (`M10-T41`–`T44`):** `README.md` (`>=9` valid product Mermaid diagrams + genuine screenshots), `ADR-006`, `SECURITY.md`, `CONTRIBUTING.md`, `THIRD_PARTY_NOTICES`, `CHANGELOG.md`, complete `reports/mission-10/` ledger, scoped conventional commits pushed cleanly to `origin/main` as `aaryx`, and remote CI verification.
