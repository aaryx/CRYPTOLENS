# Mission 11 BASTION — Browser Extension Security & Footprint Report (`M11-T18`–`M11-T22`, `M11-T25`)

**Artifacts Audited & Hardened:** `web/extension/manifest.json`, `web/src/extension_background.ts`, `web/src/main.ts`, `web/src/worker.ts`, `web/src/audit_adapter.ts`, `web/scripts/prepare_assets.mjs`.

## 1. MV3 Security Boundary Hardening

- **Minimal Permissions & CSP:** Verified by `audit_extension.mjs` (`22` scanned files, PASS): permissions strictly `["activeTab", "contextMenus", "storage"]`; zero `host_permissions` (`<all_urls>` rejected via `M11-MUT-12`), zero `content_scripts`, zero external CDNs, zero `innerHTML`, and CSP `"extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; default-src 'self'; worker-src 'self'"`.
- **Service Worker URL & Handoff Sanitization (`extension_background.ts`, `M11-T19`):**
  - Hardened `isAllowedInspectionUrl` and `sanitizeHandoffMessage` to reject control/whitespace bytes, reject `http`/`https` URLs `> 4096` chars, restrict `data:` URIs strictly to raster base64 prefixes (`data:image/png;base64,`, `jpeg`, `jpg`, `webp`, max `262,144` chars), explicitly block `data:image/svg+xml` / `data:text/html` / `javascript:` / `file:` (`M11-MUT-09` killed), and sanitize `tabId` to non-negative safe integers (`null` otherwise).
  - `web/src/main.ts` immediately clears `cryptolens_last_handoff` from `chrome.storage.session` upon consumption to eliminate stale handoff replay.
- **Worker Ingress & Resource Bounds (`worker.ts`, `M11-T22`):** Enforced fail-closed pre-WASM admission checks on `assetBytes` (`1..=64 MiB`), `anchorPem` (`<= 512 KiB`), `spatialProofJson` (`<= 8 MiB`), and `modelBytes` (`1..=128 MiB`).
- **DOM & HTML Export Escaping (`audit_adapter.ts`, `main.ts`):** Uses `textContent` (`setTextSafe`) and `escapeHtmlText`, verified against `<img src=x onerror=alert(1)>` XSS & CSV formula injection (`run_ts_security_tests.mjs` 5/5 checks PASS; Chromium MV3 E2E `0` console/page errors).

## 2. MV3 Extension Footprint Reduction (`M11-T25`)

Pruned redundant legacy ORT Web backends (`.asyncify.*` 27.42 MiB, `.jspi.*` 17.09 MiB, duplicate non-minified `.js`/`.mjs` wrappers) in `web/scripts/prepare_assets.mjs`, retaining only `ort.webgpu.min.mjs`, JSEP WebGPU runtime (`.jsep.{mjs,wasm}`), and SIMD CPU fallback (`ort-wasm-simd-threaded.{mjs,wasm}`):

| Metric | M10 Baseline (`37` files) | M11 BASTION (`22` files) | Reduction | Gate (`>= 20%`) |
|---|---:|---:|---:|---|
| Unpacked `web/extension-dist/` | `101,417,516` bytes (`96.72 MiB`) | **`50,810,238` bytes (`48.46 MiB`)** | **`-49.90%` (`-50.61 MB`)** | **PASS** |
| Packaged `.zip` archive | `26,160,195` bytes (`24.95 MiB`) | **`13,438,808` bytes (`12.82 MiB`)** | **`-48.63%` (`-12.72 MB`)** | **PASS** |

Verified live in Chromium 158 MV3 E2E + WASM `run_browser_suite.mjs` (`wasm_simd`, `cryptolens-wasm`, WebCodecs video pipeline clean, `0` external network requests).
