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

## 4. Mission 02 AXIOMA Reproduction Commands (Rust, Differential, Native Canary, WASM, Audit)

```powershell
# Add user Cargo tools to PATH cleanly for the shell session
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# 1. Rust formatting, strict clippy, release CLI build, and 86-test workspace suite
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p cryptolens-fixtures

# 2. Supply-chain & license audit (expects RUSTSEC-2023-0071 upstream RSA disclosure)
cargo audit
cargo deny check

# 3. Native OS-level offline HTTP canary (requires release CLI binary built above)
.\.venv\Scripts\python.exe .\experiments\native-privacy\run_native_offline_canary.py

# 4. Differential Rust-vs-Python verification & M02 schema tests (18 + 3 = 21 tests)
.\.venv\Scripts\python.exe -m pytest tests\differential tests\test_m02_schema_and_reports.py -v

# 5. 42-variant adversarial corpus verification & microbenchmarks
.\.venv\Scripts\python.exe .\experiments\c2pa-adversarial\build_adversarial_corpus.py
.\.venv\Scripts\python.exe .\experiments\c2pa-benchmarks\run_benchmarks.py

# 6. WebAssembly compile + headless Chrome verification probe
Push-Location experiments\wasm-c2pa-probe
wasm-pack build --target web --no-opt
Pop-Location
.\.venv\Scripts\python.exe .\experiments\wasm-c2pa-probe\run_browser_wasm_probe.py
```

## 5. Mission 03 SPATIUM Reproduction Commands (Spatial Integrity, Parity, Benchmark & Privacy)

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# 1. Full Rust workspace checks + Python suite with branch coverage
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
.\.venv\Scripts\python.exe -m pytest tests -v --cov=cryptolens_ref --cov-branch

# 2. 44-variant spatial adversarial corpus & C2PA spatial signing experiments (ephemeral keys)
.\.venv\Scripts\python.exe .\experiments\spatial-signing\run_spatial_signing_experiment.py
.\.venv\Scripts\python.exe .\experiments\spatial-adversarial\build_spatial_adversarial_corpus.py

# 3. Multi-tile benchmark (8x8..128x128 + 2048x1536 memory ceiling) & trade-off figure
.\.venv\Scripts\python.exe .\experiments\spatial-benchmark\run_spatial_benchmark.py

# 4. Native/Python/WASM cross-language parity & JPEG zune-jpeg vs Pillow check
Push-Location experiments\wasm-c2pa-probe
wasm-pack build --target web --no-opt
Pop-Location
.\.venv\Scripts\python.exe .\experiments\wasm-c2pa-probe\run_browser_wasm_probe.py
.\.venv\Scripts\python.exe -m pytest tests\differential -v

# 5. Native OS-level spatial offline loopback HTTP canary
cargo build --release -p cryptolens-fixtures
.\.venv\Scripts\python.exe .\experiments\native-privacy\run_spatial_offline_canary.py
```

## 6. Mission 04 SIGNUM Reproduction Commands (Watermarking, Calibration, Parity & Privacy)

```powershell
# 1. Verify pinned MIT TrustMark Variant Q ONNX weights offline (SHA-256 against models/model-lock.json)
.\.venv\Scripts\python.exe .\scripts\acquire_watermark_models.py --verify-only

# 2. Run Classical DCT-QIM baseline, Calibration, 16x54 Robustness Benchmark, Creator Signing & ONNX/WebGPU Probe
.\.venv\Scripts\python.exe .\experiments\watermarking\classical-baseline\run_classical_baseline.py
.\.venv\Scripts\python.exe .\experiments\watermark-calibration\run_calibration_experiment.py
.\.venv\Scripts\python.exe .\experiments\watermark-robustness\run_robustness_and_quality_benchmark.py
.\.venv\Scripts\python.exe .\experiments\hybrid-creator-signing\run_hybrid_signing_experiment.py
.\.venv\Scripts\python.exe .\experiments\onnx-watermark-parity\run_onnx_and_browser_probe.py

# 3. Run Loopback Zero-Egress Offline Privacy Canary for TrustMark + Offline Registry + CLI Reconciliation
.\.venv\Scripts\python.exe .\experiments\native-privacy\run_watermark_offline_canary.py

# 4. Run full Mission 04 differential parity, adversarial & Rust reconciliation tests
cargo build --release -p cryptolens-fixtures
cargo test -p cryptolens-policy --test watermark_reconciliation_tests
.\.venv\Scripts\python.exe -m pytest tests\test_watermark_tdd.py tests\test_m04_watermark_adversarial_and_unit.py tests\differential\test_watermark_policy_parity.py -v
```

## 7. Mission 05 SPECTRA Reproduction Commands (Passive Forensics, Calibration, Parity & Privacy)

```powershell
# 1. Verify zero-pickle SHA-256 ONNX forensic artifacts strictly offline
.\.venv\Scripts\python.exe .\scripts\acquire_forensic_models.py --verify-only

# 2. Rebuild source-disjoint forensics dev/calibration corpus & verify zero leakage
.\.venv\Scripts\python.exe .\datasets\forensics\build_forensics_corpus.py

# 3. Fit calibration strictly on calibration split & evaluate one-shot pilot_eval + plots
.\.venv\Scripts\python.exe .\experiments\forensics-benchmark\run_forensics_benchmark.py

# 4. Run 20-family adversarial transformation & TrustMark Q / C2PA interference sweep
.\.venv\Scripts\python.exe .\experiments\forensics-benchmark\run_adversarial_forensics.py

# 5. Run ONNX CPU latency/parity + Chromium WASM/WebGPU capability probe
.\.venv\Scripts\python.exe .\experiments\onnx-forensics-probe\run_forensic_onnx_and_browser_probe.py

# 6. Run OS/loopback HTTP zero-egress privacy canary (Classical + TruFor + SAFIRE + Python/Rust reconcile)
.\.venv\Scripts\python.exe .\experiments\native-privacy\run_forensics_offline_canary.py

# 7. Run 32-mutant security campaign + full 4-signal Rust/Python suites
.\.venv\Scripts\python.exe .\scripts\run_m05_mutation_campaign.py
cargo test --workspace
.\.venv\Scripts\python.exe -m pytest tests -v --cov=cryptolens_ref --cov-branch
```

## 8. Mission 06 NEXUS Reproduction Commands (Paraconsistent Fusion v2, Casebook, Calibration Audit & Mutation)

```powershell
# 1. Verify LOO-Cluster-CV passive calibration remediation + watermark resolution strata (requires local models)
.\.venv\Scripts\python.exe .\experiments\forensics-benchmark\run_m06_calibration_audit.py

# 2. Rebuild 66-scenario cross-signal casebook and execute 8 baselines + 7 ablations + E2E runtime/memory
.\.venv\Scripts\python.exe .\experiments\hybrid-fusion\build_adversarial_casebook.py
.\.venv\Scripts\python.exe .\experiments\hybrid-fusion\run_hybrid_ablation_pilot.py

# 3. Compute confirmatory Mission 07 power & MDE bounds (N>=150..200)
.\.venv\Scripts\python.exe .\experiments\hybrid-fusion\compute_m07_power.py

# 4. Run 32-mutant security campaign + Python/Rust v2 differential parity + invariant suites
cargo build --release -p cryptolens-fixtures
.\.venv\Scripts\python.exe .\scripts\run_m06_mutation_campaign.py
.\.venv\Scripts\python.exe -m pytest tests -rs --cov=cryptolens_ref --cov-branch
```



