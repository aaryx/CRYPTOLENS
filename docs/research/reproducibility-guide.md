# CRYPTOLENS Mission 01 — Reproducibility Guide (`M01-T13`)

**Primary Skills Used:** `cryptolens-reproducibility`, `verification-before-completion`

## 1. Pinned Runtime & Toolchain Versions

| Component | Version / Pin | Verification Source |
|---|---|---|
| Python `.venv` | `3.14.3` | `.venv\Scripts\python.exe --version` |
| Core Python Verification Packages | `c2pa-python==0.39.1`, `jsonschema==4.26.0`, `hypothesis==6.170.32`, `pytest==9.2.0`, `pytest-cov==7.1.0`, `coverage==7.18.0`, `scipy==1.18.1`, `numpy==2.5.5`, `pillow==13.0.0`, `cryptography==51.0.1` | `.venv\Scripts\python.exe -m pip list` |
| `rustup` / `rustc` / `cargo` | `1.29.3` / `1.100.1` / `1.100.1` (`wasm32-unknown-unknown` target installed) | `environment/mission-01-toolchain-manifest.json` |
| `c2patool` | `0.29.0` (`SHA-256 cc36c274a9a2cfc20f356d5d5c7f8b2c01e906e6550a45018d7fca0158cf5b8a`) | `third-party/c2patool/c2patool.exe --version` |
| `cargo-audit` / `cargo-deny` / `wasm-bindgen` / `wasm-pack` | `0.23.0` / `0.22.3` / `0.2.130` / `0.15.1` (SHA-256 verified in `%USERPROFILE%\.cargo\bin`) | `environment/mission-01-toolchain-manifest.json` |

> **Hardware Profile:** AMD Ryzen 5 5600H (6C/12T), ~7.34 GiB system RAM, NVIDIA RTX 3050 Laptop GPU (4096 MiB VRAM), Windows 11 (`10.0.26300`).

## 2. Deterministic Re-Execution Commands (PowerShell 5.1)

```powershell
# 1. Validate project skill ecosystem (expected: 71 PASS, 1 benign warning)
.\.venv\Scripts\python.exe .\scripts\validate_skills.py
.\.venv\Scripts\python.exe .\scripts\test_skill_activation.py
.\.venv\Scripts\python.exe .\.agents\skills\gravitas\scripts\doctor.py

# 2. Validate JSON schemas (Draft 2020-12) and run full test + coverage suite
.\.venv\Scripts\python.exe -m pytest tests -v --cov=cryptolens_ref --cov-report=term-missing

# 3. Reproduce C2PA feasibility suite (ephemeral in-memory *.test keys; requires third-party\c2patool\c2patool.exe)
.\.venv\Scripts\python.exe .\experiments\c2pa-feasibility\run_c2pa_feasibility.py

# 4. Reproduce spatial Merkle benchmarks & ROOT_ONLY failure checks
.\.venv\Scripts\python.exe .\experiments\spatial-integrity\run_spatial_experiments.py

# 5. Reproduce a priori statistical power calculations
.\.venv\Scripts\python.exe .\experiments\statistical-power\run_power_analysis.py

# 6. Rebuild and verify leak-free pilot dataset corpus & SHA-256 manifest
.\.venv\Scripts\python.exe .\datasets\pilot\build_pilot_corpus.py
```

## 3. Clean-Room & Offline Guarantees

- All commands above run **100% offline** with zero network requests (`tests/test_privacy_offline.py` actively asserts `socket`/`urllib`/`requests`/`http.client` denial).
- No private keys are stored in the repository; `run_c2pa_feasibility.py` generates fresh ephemeral keys on each run (manifest UUIDs/timestamps in `03..11` fixtures vary per fresh signing run while semantic validation states remain invariant).
- `datasets/pilot/build_pilot_corpus.py` uses fixed deterministic PRNG seeds (`1000..1005`), producing bit-identical PNG assets and SHA-256 digests across runs.
