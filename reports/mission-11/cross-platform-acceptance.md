# Mission 11 BASTION — Cross-Platform Acceptance & Release Gate Report (`M11-T36`–`M11-T39`)

| Platform / Runtime | Local Verification Status | Remote GitHub Actions Gate | Honest Limitations |
|---|---|---|---|
| **Windows 11 (`win32`, x86_64)** | **Verified locally**: `cargo test --workspace`, `release` CLI + 8-step isolated clean prefix test, `pytest --cov`, Chromium `158` MV3 E2E, WASM suite (`0` external requests). | `Build & Test (windows-latest)` in `.github/workflows/ci.yml` | Discretionary hardware WebGPU adapter not exposed by headless Chromium (falls back cleanly to `wasm_simd`). |
| **Linux (`ubuntu-latest`)** | **Verified remotely via GitHub Actions** (`Build & Test (ubuntu-latest)`, `Linux Rust Coverage`, `WASM Build, Parity & Browser Security`, `Bounded Linux libFuzzer Sweep`). | Verified after final M11 push (`M11-T43`) | Native local WSL2 remains intentionally untouched (`environment/compatibility-matrix.md`). |
| **macOS (`macos-latest`)** | Added **`macos-build-smoke`** job in `.github/workflows/ci.yml` (`cargo clippy --workspace --all-targets -- -D warnings`, `bastion_p0_tdd`, `bastion_properties`, `cli_acceptance_tdd`). | Verified on GitHub `macos-latest` runner after push | Core CLI & Rust engine tested via smoke runner only; Safari WebCodecs / Chromium macOS MV3 E2E NOT claimed verified locally. |
| **Discrete Hardware WebGPU** | **`BLOCKED / NOT_VERIFIED`** | Explicitly gated (`hardware_accelerated_verified == false`) | Software renderers (`WARP`, `SwiftShader`) detected and rejected cleanly. |
