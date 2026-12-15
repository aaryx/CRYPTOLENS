# Mission 11 BASTION — Privacy & Offline Isolation Report (`M11-T20`, `M11-T21`)

## 1. Offline Strictness & Network Isolation

- **Native Engine & Python Reference:** `ExecutionMode::OfflineStrict` sets `network_egress_allowed: false` across `UnifiedAuditReport`, rejects remote C2PA manifest fetching (`manifest.inaccessible`), skips outbound OCSP/CRL AIA fetches (`REVOCATION_UNCHECKED_OFFLINE`), and passes `monkeypatch` socket-connection blocker tests (`tests/test_privacy_offline.py` + `tests/test_m10_product_and_parity.py`).
- **Shareable Default Redaction (`RedactMode::ShareableDefault`):** CLI `verify`, batch exports, HTML exports, and MV3 workspace outputs strip parent directory components by default (`sanitize_source_label`), preventing workspace username/path leakage (`private_case_folder` absent in both JSON & HTML; `--no-redact` requires explicit user flag).
- **Evidence Bundle Media Non-Retention:** `write_evidence_bundle` and browser manifest export set `source_media.media_retained = false` and never copy source media binaries into exported proof folders (`verify_evidence_bundle` rejects `media_retained == true`).
- **Playwright MV3 Network Firewall Evidence:** Chromium MV3 E2E (`run_mv3_extension_e2e.mjs`) and `run_browser_suite.mjs` intercepted all outbound HTTP(S) attempts and recorded **`external_requests_count: 0`**.
