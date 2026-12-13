# Mission 08 Research & Security Risk Register (`M08-T25`)

Updated risk register reflecting verified state as of Mission 08 (`FORGEMESH`), preserving unresolved Mission 02–07 advisories without suppression.

| Risk ID | Subsystem | Description | Severity | Current Status / Mitigation | Release Blocker? |
|---|---|---|---|---|---|
| `RR-M08-01` | Supply Chain (`RustSec`) | `RUSTSEC-2023-0071` (`rsa 0.9.10` Marvin Attack via `c2pa_raw_crypto`), `RUSTSEC-2026-0543` (`chrono 0.4.45` unmaintained), `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4` unmaintained) | **High** | Retained unsuppressed in `security.yml` & documented in `security-advisory-assessment.md`; CRYPTOLENS itself signs ES256 (`p256`), never RSA | **Yes (Production Crypto Release)** |
| `RR-M08-02` | Browser WebGPU | Host Chrome `158` on Windows returned `null` or Microsoft WARP (`arch="warp"`) rather than hardware RTX 3050 WebGPU | **Medium** | Runtime detector + WARP anti-spoof explicitly block HW claim; WASM SIMD + ORT WASM verified (`hardware_accelerated_verified = false`) | **Yes (HW WebGPU Claim)** |
| `RR-M08-03` | Memory (`SAFIRE`) | `SAFIRE-Swift-MLX` exhibits `3.70 GB` transient OS Peak Working Set even with ORT arena disabled | **Medium** | Gated strictly to `DEEP_RESEARCH` profile; excluded from `FAST`/`BALANCED` & 32-bit browser WASM | No (for native CLI/Python `FAST`/`BALANCED`) |
| `RR-M08-04` | Quantization (`TrustMark Q`) | Dynamic INT8 failed ORT graph type validation (`tensor(float16)` at `/decoder/Flatten_output_0`) | **Low** | Rejected candidate; retains verified `decoder_Q.onnx` FP32 (`45.21 MB`) with `tensorReuse` in ORT WASM | No |
| `RR-M08-05` | Licensing (`TruFor`) | `TruFor` weights (`trufor_research_v1`) remain nonprofit research-only; INT8 variant inherits same restriction | **High** | Hard license gate (`RESEARCH_ONLY_LICENSE_BLOCKED`) enforced without opt-in; excluded from git/distributable OSS core | **Yes (Commercial OSS Bundling)** |
| `RR-M08-06` | CPU Latency (High-Res Forensics) | `512x512` stride-384 tiled TruFor scan on `2048x1536` (`20` tiles) requires `~100–108s` CPU time | **Medium** | Documented transparently; users select `FAST` (`~1.4ms` native C2PA / `~0.72ms` spatial) or `BALANCED` unless deep localization requested | No |
| `RR-M08-07` | Environment (WSL2 & GPU Profiler) | Broken WSL2 Debian instance on host limits local Linux `libFuzzer` re-runs (Linux coverage verified instead on Ubuntu CI) | **Low** | Ubuntu CI runs all Python, Rust, WASM/browser, and fuzz targets natively without relying on local WSL2 | No |
