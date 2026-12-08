# Mission 01 Toolchain Installation Log (`M01-T02`)

- **Date**: 2026-12-08
- **Host**: Windows 11 (`10.0.26300`), PowerShell `5.1`

## Verified Installations Executed

1. **MSVC & Windows SDK Discovery**: Located pre-installed `MSVC 14.50.35717` (`cl.exe`, `link.exe`) under `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\14.50.35717\bin\Hostx64\x64\` and `Windows SDK 10.0.26100.0`.
2. **Rustup & Stable Toolchain**:
   - Downloaded `rustup-init.exe` v1.29.3 (`Apache-2.0 OR MIT`) from `static.rust-lang.org`, verified SHA-256 (`38027d51d69a5d05493627a0634dbea52d6cd793c8f072d2373d3f4163eec7db`), installed `stable-x86_64-pc-windows-msvc` (`rustc 1.100.1`, `cargo 1.100.1`, `clippy 0.1.100`, `rustfmt 1.11.0-stable`), and added `wasm32-unknown-unknown`.
3. **Cargo Security & WASM Tooling** (SHA-256 verified against GitHub release digests before extraction into `%USERPROFILE%\.cargo\bin`):
   - `cargo-audit` `v0.23.0` (`aafeb61206730029601a72e669a12231f8674427e6248d02f6cb382cb36d56b4`)
   - `cargo-deny` `0.22.3` (`244ce1116e926a0c16dec32fffcaac92f6580c14768c8609c3be6861291d724c`)
   - `wasm-bindgen` `0.2.130` (`844d23f1b56097549b936dd2e0d561fadebc1e8c9e985d5068b6b919654104ad`)
   - `wasm-pack` `v0.15.1` (`80afe1f95aaa3f7442917c4457c8316bd1a383c1f27eb0e40601ff3ee3217583`)
4. **C2PA Tooling**:
   - `c2patool` `v0.29.0` (`Apache-2.0`) verified (`cc36c274a9a2cfc20f356d5d5c7f8b2c01e906e6550a45018d7fca0158cf5b8a`) and extracted to `third-party/c2patool/` (gitignored).
   - `c2pa-python==0.39.1`, `coverage==7.18.0`, and `pytest-cov==7.1.0` installed into `.venv`.
5. **WSL2 Diagnosis (Read-Only)**:
   - Inspected `HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss\*`: `Debian` points to `D:\Project\devsecops-security-pipeline\.tools\wsl` (`Version 2`), whose `ext4.vhdx` and directory do not exist. Left untouched per non-destructive policy.
