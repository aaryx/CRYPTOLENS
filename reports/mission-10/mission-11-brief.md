# Mission 11 Brief — Packaging Hardening, Upstream Crypto Remediation & Verified Hardware Accel (`PRISM Follow-Up`)

## Recommended Focus Areas

1. **Upstream `rsa` / `RUSTSEC-2023-0071` Remediation:** Track `c2pa-rs` / `c2pa_raw_crypto` upgrades eliminating or isolating vulnerable `rsa` crate versions once upstream releases compatible pure-Rust alternatives without weakening C2PA validation.
2. **Real Hardware WebGPU Benchmark & Size Slimming:** Execute `web/scripts/run_m08_browser_and_wasm_bench.py` on a system exposing a non-software Vulkan/D3D12/Metal WebGPU adapter, and prune unused `onnxruntime-web` binary variants (`asyncify`/`jspi` when unneeded) from the unpacked MV3 bundle to cut unpacked footprint from ~97 MB to <35 MB.
3. **Cross-Platform macOS CLI Release Verification:** Add macOS (`macos-latest`) release build & standalone clean-install CLI smoke tests alongside Windows and Ubuntu.
4. **Compact Permissive Spatiotemporal Localizer:** Only integrate a neural pixel/video tamper detector into default product profiles if a `<50 MB` permissive-weight checkpoint passes the frozen evaluation protocol cleanly (`M09-T15` follow-up).
