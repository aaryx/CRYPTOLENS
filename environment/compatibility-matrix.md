# CRYPTOLENS Environment Compatibility Matrix

Measured on **2026-12-07** on `WIN11 / PowerShell 5.1 / Ryzen 5 5600H / 8 GB RAM / RTX 3050 4GB`.

| Capability / Component | Status | Measured Version / Outcome | Blocking Impact | Recovery / Remediation Path |
|---|---|---|---|---|
| **Git & GitHub CLI** | READY | `git 2.53.0.windows.3`, `gh 2.100.0` | None | Ready |
| **Python Scientific Core (`.venv`)** | READY | `Python 3.14.3` + `numpy`, `scipy`, `pandas`, `pillow`, `matplotlib`, `seaborn`, `opencv-python-headless`, `scikit-image`, `scikit-learn`, `pytest`, `hypothesis`, `onnx`, `onnxruntime`, `cryptography`, `jsonschema`, `pyyaml`, `requests` | None for CPU research/ONNX | PyTorch deferred intentionally until Mission 01/02 GPU experiments |
| **GRAVITAS Runtime & CLI** | READY (Core) | `gravitas 4.0.0` (`python -m gravitas_cli`), Core skill SHA-256 verified; `agy` CLI not installed | Native hooks (`agy`) absent; Core workflow active | Install `agy` CLI if Antigravity Native hooks are desired |
| **Node.js / npm / pnpm** | READY | `node v24.14.1`, `npm 11.11.0`, `pnpm 10.34.3` | None | Ready for future MV3 / TypeScript / `c2pa-js` builds |
| **FFmpeg / FFprobe** | READY | `ffmpeg 9.0.2-full_build` / `ffprobe 9.0.2` | None | Ready for video forensics & container inspection |
| **OpenSSL** | READY (Git usr/bin) | `OpenSSL 3.5.5 27 Jan 2026` (`C:\Program Files\Git\usr\bin\openssl.exe`) | Not on default PowerShell `PATH` | Invoke via full path or add Git `usr\bin` to session `PATH` |
| **Rust Toolchain (`rustup`, `rustc`, `cargo`)** | **MISSING** | `NOT_FOUND` | Blocks Rust core builds, `c2pa-rs`, `wasm-pack`, `cargo-audit`, `cargo-deny`, `cargo-nextest` | Install Visual Studio C++ Build Tools + `rustup-init` (requires user authorization) |
| **C/C++ MSVC Compiler (`cl.exe`)** | **MISSING** | VS 2022 / VS 18 directories present without `cl.exe` workload | Blocks native `x86_64-pc-windows-msvc` Rust linking | Install MSVC v143 C++ Build Tools via Visual Studio Installer |
| **`c2patool` CLI** | **MISSING** | `NOT_FOUND` | Blocks direct CLI C2PA fixture verification until installed or built via Cargo | Install official `c2patool` release binary or `cargo install c2patool` |
| **WSL2 Linux (`Debian`)** | **BROKEN / BLOCKED** | `ERROR_PATH_NOT_FOUND` (`D:\Project\devsecops-security-pipeline\.tools\wsl\ext4.vhdx` missing) | Blocks `cargo-fuzz`, `libFuzzer`, `ASan` fuzzing campaigns | Repair/unregister broken WSL distro (`wsl --unregister Debian`) & install clean Ubuntu/Debian WSL2 |
| **Docker Desktop** | PRESENT (Stopped) | `docker.exe` present; WSL backend `docker-desktop` stopped | Untested / unused in Mission 00 | Start Docker Desktop if containerized Linux fuzzing is preferred over WSL2 |
| **Chrome WebAssembly** | **READY** | Chrome `158.0.8127.108` (`wasm: true` in secure localhost context) | None | Ready for WASM CPU path |
| **Chrome WebGPU (Hardware GPU)** | **LIMITED / SOFTWARE ONLY IN HEADLESS** | Default headless: `requestAdapter() == null`; `--enable-unsafe-webgpu`: SwiftShader software (`has_f16: false`, `maxBufferSize: 1 GiB`) | Hardware RTX 3050 WebGPU unverified in interactive Chrome; headless uses software fallback | Always require WASM CPU fallback (`cryptolens-wasm-webgpu`); test interactive Chrome GPU separately |
| **Academic Tooling (`pandoc`, `pdflatex`, `zotero`, `uv`)** | **MISSING** | `NOT_FOUND` | Blocks local LaTeX PDF compilation & Zotero GUI sync | Install `uv`, `pandoc`, MiKTeX/TeXLive, Zotero when drafting manuscript; BibTeX `.bib` & Markdown ready now |
| **RAM Constraint (8 GB)** | **CONSTRAINED** | ~7.34 GiB total system RAM | Restricts heavy local LLM/diffusion/multi-model batch runs; requires streaming/tiling | Enforce `MAX_TOTAL_PIXELS`, single-model loading, tiled inference, and `D:\` swap/cache placement |
