# CRYPTOLENS Mission 02 — Native Process Offline Execution Assurance (`M02-T10`)

**Primary Skills:** `cryptolens-privacy-engineering`, `cryptolens-adversarial-testing`, `cryptolens-reproducibility`, `gravitas-highstakes`  
**Artifact:** [native_canary_results.json](../../experiments/native-privacy/native_canary_results.json)

## 1. Compile-Time & Configuration Offline Isolation

| Layer | Control Implemented | Verified Status |
|---|---|---|
| **Compile-time Cargo Feature Isolation** | `Cargo.toml` sets `c2pa = { version = "0.92.5", default-features = false, features = ["rust_native_crypto"] }`, stripping `default_http` (`http_reqwest`, `http_ureq`, `http_wasi`, `http_wstd`) and `fetch_remote_manifests` from compilation (`cargo tree -p cryptolens-provenance`). | **VERIFIED** |
| **Runtime SDK Configuration** | `build_c2pa_context()` enforces `ocsp_fetch: false`, `remote_manifest_fetch: false`, explicit `user_anchors` only. | **VERIFIED** |
| **Policy Guard (`M02-T05`)** | `verify_c2pa_asset_bytes()` returns `PolicyViolation` if `policy.mode == OfflineStrict` receives `ExecutionMode::OnlineAuthorized`. | **VERIFIED (`adversarial_assurance`)** |

## 2. Empirical OS-Level Loopback Canary Results (`cryptolens-fixtures.exe`)

Rather than relying on Python `monkeypatch` (which cannot intercept native Rust sockets), [run_native_offline_canary.py](../../experiments/native-privacy/run_native_offline_canary.py) started an OS TCP listener (`127.0.0.1:<ephemeral_port>`) and verified live logging via `/canary-self-test` before executing **`target/release/cryptolens-fixtures.exe verify`** as an independent native Windows process on two adversarial test JPEGs:

1. **AIA OCSP/CAIssuers URI Embedded Leaf (`aia_ocsp.jpg`)**: Certificate carried `http://127.0.0.1:<port>/ocsp` and `http://127.0.0.1:<port>/ca.crt`.
   - Observed result: `VERIFIED_PROVENANCE` under pinned Research CA, `signer_trust = TRUSTED_OFFLINE_UNCHECKED`, `informational_codes = ["signingCredential.ocsp.skipped"]`.
   - Observed loopback HTTP requests: **`0`**.
2. **Remote Manifest URL JPEG (`remote_ref.jpg`, `set_no_embed()` + `set_remote_url(...)`)**: Asset carried live URI `http://127.0.0.1:<port>/remote.c2pa`.
   - Observed result: `ABSTAIN`, `provenance_status = UNAVAILABLE`.
   - Observed loopback HTTP requests: **`0`**.

## 3. Instrumentation Boundaries & Limitations

- Local HTTP canary verification proves neither `cryptolens-fixtures.exe` nor `c2pa 0.92.5` initiated loopback HTTP connections during AIA-OCSP or remote-manifest asset verification.
- Global Windows Firewall rules were NOT modified (`M02-T10` non-destructive requirement); kernel ETW DNS packet capture outside our local TCP endpoint was not enabled.
- Compile-time omission of `default_http` provides an additional structural guarantee across arbitrary non-loopback hosts.
