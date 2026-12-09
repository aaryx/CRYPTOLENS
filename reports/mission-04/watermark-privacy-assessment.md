# CRYPTOLENS Mission 04 — Watermark Privacy & Network Isolation Assessment (`M04-T15`)

**Primary Skills:** `cryptolens-privacy-engineering`, `gravitas-highstakes`, `cryptolens-adversarial-testing`, `audit-context-building`

## 1. Zero-Egress Offline Execution Verification

- **Native/Python Watermark Canary ([watermark_canary_results.json](../../experiments/native-privacy/watermark_canary_results.json)):**
  - Embedded HTTP `http://127.0.0.1:<port>/ocsp-canary` AIA URL inside research leaf X.509 cert and `c2pa.soft-binding` assertions; validated local loopback server HTTP 200 reachability before target run (`canary_self_test_passed: true`).
  - Executed `OfflineTrustMarkOnnxBackend.from_lockfile()` -> `encode()` -> `c2pa.Builder.sign()` -> `OfflineProvenanceRegistry.register_record()` / `lookup()` / `verify_recovered_record()` -> `normalize_watermark_observations()` -> `reconcile()`.
  - **Observed Outbound HTTP Requests:** **`0`** (`remote_manifest_fetch = false`, `ocsp_fetch = false`, strictly local ONNX files).
- **Instrument Scope Disclosure:** Loopback canary verifies zero TCP/HTTP calls to embedded OCSP/URI probes under default `offline_strict`; comprehensive OS kernel firewall or full ETW packet sniffing was not invoked cleanly without administrative elevation.

## 2. Persistent Identifier & Linkability Risks (Mandatory Disclosure)

1. **Cross-Distribution Linkability (`TH-WM-12`, `INV-WM-08`):** Even an opaque 48-bit CSPRNG locator embedded in pixel intensities remains readable across metadata-stripped JPEG/WebP re-uploads, making two separately shared derivatives **linkable** back to the same watermark identifier if recovered by any verifier running the public MIT `decoder_Q.onnx`. Watermarking is therefore **NOT inherently anonymous or privacy-preserving** cleanly without creator consent!
2. **Explicit Creator Opt-In Guard Enforced:** Both `OfflineTrustMarkOnnxBackend.encode(..., creator_opt_in=...)` and `OfflineProvenanceRegistry.register_record(..., creator_opt_in=...)` **reject persistence/embedding (`ValueError`) unless `creator_opt_in=True` is passed explicitly** (`creator_opt_in_encode_enforced: true`, `creator_opt_in_registry_enforced: true`).
3. **Minimal Payload / Zero PII Policy:** `WatermarkPayloadV1` embeds solely `(version=1, namespace_id, 48-bit random locator)` (`0` usernames, GPS, device serials, or capture locations in bits), and reports redact local usernames/paths (`private_key_leak_in_report: false`, `local_path_leak_in_report: false`).
