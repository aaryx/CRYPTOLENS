# Mission 01 Toolchain Verification Report (`M01-T02`)

## 1. Execution Verification Matrix

| Check | Exact Command | Observed Result | Status |
|---|---|---|---|
| Rust formatter | `cargo fmt -- --check` (in `rust_probe`) | Exit `0`, clean | **PASS** |
| Rust linter | `cargo clippy --all-targets -- -D warnings` | Exit `0`, zero warnings | **PASS** |
| Rust unit tests | `cargo test` | Exit `0`, `1 passed; 0 failed` | **PASS** |
| Native Windows MSVC link & run | `cargo run` | Exit `0`, `cryptolens_rust_probe=42` | **PASS** |
| Rust-to-WASM compilation | `cargo build --target wasm32-unknown-unknown --release` | Exit `0`, `rust_probe.wasm` (`36,506` bytes) | **PASS** |
| Browser WASM execution | `python test_rust_wasm_chrome.py` (Chrome `158.0.8127.108`) | Exit `0`, `{"sum": 42, "has_gpu": true}` | **PASS** |
| `c2patool` execution | `c2patool.exe experiments/feasibility/sample_unsigned.png` | Exit `1` (`Error: No claim found` — expected on unsigned PNG) | **PASS** |
| `c2pa-python` import | `.venv\Scripts\python.exe -c "import c2pa..."` | Exit `0`, `0.39.1` | **PASS** |
| Cargo security & WASM CLIs | `cargo audit --version`, `cargo deny --version`, `wasm-bindgen --version`, `wasm-pack --version` | Exit `0` for all 4 | **PASS** |
| `cargo-fuzz` / Linux ASan | WSL2 `Debian` missing `ext4.vhdx` | Unsupported on native Windows MSVC | **BLOCKED** |

## 2. WebGPU vs. Software Rasterization Note

- Browser WASM execution (`WebAssembly.instantiate` on compiled Rust code) succeeded cleanly in Chrome `158.0.8127.108`.
- Hardware RTX 3050 WebGPU remains **unverified** in headless Chrome (`requestAdapter() == null` by default; `SwiftShader` software rasterizer under `--enable-unsafe-webgpu`). SwiftShader is explicitly classified as software fallback, never hardware GPU acceleration.
