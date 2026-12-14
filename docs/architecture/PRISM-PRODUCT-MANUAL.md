# CRYPTOLENS PRISM (`v0.3.0-preview`) — Product & Audit Workspace Manual

> *Never assume authenticity. Establish evidence, verify integrity and communicate uncertainty.*

## 1. Product Surfaces

1. **Shared Rust Application API (`crates/cryptolens-engine`):** `#![forbid(unsafe_code)]`, `publish = false`. Provides bounded inspection, offline C2PA + spatial + BMFF verification, `CancellationToken`, `ProgressSink`, capability discovery, model lock validation/provisioning, HTML/CSV/JSON report rendering, evidence bundle export/verification, and non-custodial local creator signing.
2. **Native Offline CLI (`crates/cryptolens-cli` -> `cryptolens`):** Dedicated user-facing command-line binary (distinct from internal research oracle `cryptolens-fixtures`).
3. **Unified Draft 2020-12 Contracts (`schemas/audit-report.v1.schema.json`, `schemas/evidence-bundle.v1.schema.json`):** Cross-surface schema strictly separating cryptographic provenance, advisory watermarks, spatial commitments, heuristic temporal cues (`calibrated_video_score: null`), and tiered warnings.
4. **Chromium Manifest V3 Extension & Verification Workspace (`web/extension/` -> `web/extension-dist/`):** Minimal permissions (`["activeTab", "contextMenus", "storage"]`), zero `host_permissions`, zero persistent `content_scripts`, zero CDNs, strict MV3 CSP (`'self' 'wasm-unsafe-eval'`), and offline Web Worker execution.
5. **Non-Custodial Creator Signing & TrustMark Q Watermarking (`src/cryptolens_ref/product/` + `cryptolens creator`):** Embeds invisible BCH-protected TrustMark Variant Q watermarks *before* C2PA signing + spatial commitments, supporting encrypted PKCS#8 PEM passphrases via environment variables or stdin.
6. **Offline Governance (`cryptolens models` & `cryptolens report`):** SHA-256 lock verification (`models/model-lock.json`), license boundary gating (`TruFor` excluded from default distribution), and ES256 `REPORT_INTEGRITY_ONLY` bundle attestation.

## 2. Native CLI Reference & Exit Codes

| Exit Code | Meaning | Trigger Condition |
|---:|---|---|
| `0` | Success / Completed | Clean or inconclusive verification (e.g., missing C2PA provenance alone), inspect, capabilities, creator sign, doctor |
| `2` | Invalid Arguments | Unknown profile, missing `--recursive` on directory batch, unset `--passphrase-env`, unsafe relative bundle path |
| `3` | Unsupported Format | Unvalidated media container or codec (e.g., `.webp`, `.hevc`, fragmented MP4, encrypted `sinf`/`encv`) |
| `4` | IO / Policy / Bundle Failure | Missing file, SHA-256 mismatch in `models provision`, tampered `report verify-bundle`, cert/key parse failure |
| `5` | Resource Limit Exceeded | File bytes or `--max-files` exceeded bounded safety limits |
| `6` | Integrity Violation (`--fail-on-integrity-violation`) | Broken C2PA hard binding/signature or verified spatial Merkle mismatch |

### Common Commands

```powershell
cryptolens capabilities --json
cryptolens doctor --lockfile models/model-lock.json --workspace-root . --json
cryptolens inspect photo.png --json
cryptolens verify photo_c2pa.jpg --profile balanced --anchors trust_ca.pem --json --html audit.html --bundle-dir bundle_out
cryptolens verify tampered.jpg --profile fast --fail-on-integrity-violation --json
cryptolens batch ./inbox --recursive --max-files 64 --out-dir ./audit_reports --csv ./batch.csv --json
cryptolens report verify-bundle ./bundle_out --json
cryptolens models list --lockfile models/model-lock.json --workspace-root . --json
cryptolens creator prepare --input capture.png --json
cryptolens creator sign --input watermarked.png --output signed.png --cert chain.pem --key enc_key.pem --passphrase-env CRYPTOLENS_PASS --anchors ca.pem --watermark-json wm.json --embed-spatial --receipt-dir ./receipt
```

## 3. Unsupported Features & Explicit Exclusions

- Audio deepfake detection, cloud verification APIs, user accounts, blockchain registries, and remote databases are **excluded by design**.
- Formats outside JPEG, PNG, and monolithic H.264/AVC MP4 fail closed as `UNSUPPORTED`.
- WebGPU hardware acceleration on host Chromium exposed no verified non-software GPU adapter (`BLOCKED / NOT_VERIFIED`; falls back deterministically to WebAssembly CPU/SIMD).
