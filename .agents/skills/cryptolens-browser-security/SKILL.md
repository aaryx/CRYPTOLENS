---
name: cryptolens-browser-security
description: Use when designing or auditing Chrome Manifest V3 extension architecture, minimal permissions, CSP, packaged WASM, content-script trust boundaries, or user-triggered local media handling in CRYPTOLENS.
license: MIT
compatibility: Chrome / Chromium Manifest V3 specification; requires no external servers.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: browser-security
---

# CRYPTOLENS Browser Security

Secures the future CRYPTOLENS Chrome Manifest V3 extension against privilege escalation, untrusted DOM/media injection, CSP violations, and unintended origin data leaks.

## Scope Boundaries
- **In scope**: Chrome Manifest V3 (`manifest_version: 3`), minimal permissions (`activeTab`/contextMenus vs `<all_urls>`), Content Security Policy (`wasm-unsafe-eval` constraints, zero remotely hosted code), packaged local WASM & ONNX assets, content-script vs. service-worker/offscreen-document trust boundaries, message schema validation, origin isolation, and user-triggered media acquisition (`<input type="file">`, File System Access, right-click inspect).
- **Out of scope**: WebGPU shader/buffer math (use `cryptolens-wasm-webgpu`) and server-side/cloud processing (explicitly prohibited by CRYPTOLENS).

## Required Prerequisites
- Strict adherence to Chrome Web Store MV3 rules prohibiting remotely hosted executable code (`script-src 'self'`).
- Threat assumption that every webpage DOM, media URL, and content-script message payload is adversarial.

## Step-by-Step Workflow
1. **Minimize manifest permissions**: Prefer `activeTab` and `contextMenus` (user-triggered inspection) over broad `<all_urls>` host permissions; justify every permission in a manifest audit table.
2. **Lock down Content Security Policy**: Restrict `extension_pages` to `'self'` (adding `'wasm-unsafe-eval'` only for packaged local WASM modules, never `'unsafe-eval'` or remote origins).
3. **Package all WASM & model assets locally or via verified cache**: Never fetch executable JS/WASM at runtime from CDNs. Verify SHA-256 of any user-downloaded optional model weights cached in OPFS/IndexedDB.
4. **Harden content-script & worker boundaries**: Keep content scripts minimal (DOM coordinate/selection only); validate all `chrome.runtime` messages with strict schemas/type guards before passing bytes to WASM parsers or WebGPU offscreen documents.
5. **Handle CORS & local files safely**: Handle CORS-restricted cross-origin images transparently (report `FETCH_BLOCKED_BY_CORS` rather than silently abusing broad host permissions unless explicitly consented) and process local user-selected files without uploading them.
6. **Sanitize report rendering**: Render untrusted C2PA strings (`title`, `claim_generator`, `author`, assertion JSON) in extension UI using safe text nodes (`textContent`), never `innerHTML`, to eliminate XSS from malicious metadata.

## Security Considerations
- **Metadata XSS**: A crafted C2PA `claim_generator` or EXIF `Artist` tag containing `<script>` or `<img onerror=...>` can execute inside extension UI if rendered via unsafe DOM sinks.
- **Compromised renderer / content script**: Treat messages sent from content scripts as untrusted user input at the service-worker / offscreen boundary.

## Common Failure Cases
- **CDN script loading**: Attempting to load `onnxruntime-web` WASM/JS from jsDelivr/unpkg, violating Chrome MV3 CSP and privacy guarantees.
- **Over-privileged `<all_urls>`**: Requesting permanent read access to every website when `activeTab` user-triggered inspection suffices.
- **DOM XSS via C2PA assertions**: Rendering assertion fields directly into HTML templates without escaping.

## Expected Output Format
- **MV3 Security Audit**: `manifest_permissions | csp_policy | packaged_assets | message_validation_boundaries | metadata_xss_protections | cors_handling`

## Validation Requirements
- Automated manifest permission linter, CSP verification, and XSS payload injection test using malicious C2PA/EXIF metadata strings.

## Authoritative Reference Index
- Chrome for Developers MV3 Extensions Docs: https://developer.chrome.com/docs/extensions/
- Chrome MV3 CSP & WebAssembly documentation.
- CRYPTOLENS Permanent Operating Rules 11, 17.

## Positive Activation Examples
- "Review our Manifest V3 CSP and permission list for packaged ONNX Runtime Web WASM."
- "Audit how C2PA assertion strings flow from WASM parser output to the extension popup UI."

## Negative Activation Examples
- "Compute OCSP staple freshness in Rust." -> Use `cryptolens-pki-trust-policy`.
- "Evaluate VideoSeal watermark BER across H.264 CRF 28." -> Use `cryptolens-video-forensics`.

## Cross-Skill Dependencies
- Pairs with: `cryptolens-wasm-webgpu`, `cryptolens-privacy-engineering`, `cryptolens-media-parser-security`.
