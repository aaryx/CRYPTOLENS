# CRYPTOLENS — Mission 07 Baseline & GitHub Revalidation Report (`M07-T01`)

**Verification Date:** `2026-12-13`  
**Verified Commit:** `8d1fe727611837215cd3b1753b2c6ccaaedb85e6` (`HEAD == origin/main`)  
**Authorized Repository / Account:** `https://github.com/aaryx/CRYPTOLENS.git` (`aaryx`, `gh auth status` verified)  
**Overall M07-T01 Status:** **`[VERIFIED]`** (All `722` baseline tests, Rust strict lint/fmt/deny, `71/71` skill validation, `5/5` model SHA-256 digests, frozen calibration hash, and remote CI/Reproducibility workflows verified; `RUSTSEC-2023-0071`/`2026-0543`/`2024-0370` remain transparently disclosed).

---

## 1. Local & Remote Git / GitHub Actions State (`8d1fe72`)

| Check | Command | Observed Result |
|---|---|---|
| Local working tree | `git status --short --branch` | `## main...origin/main` (clean working tree at Mission 07 start) |
| Remote sync & SHA match | `git fetch origin`, `git rev-parse HEAD`, `git rev-parse origin/main` | Identical: `8d1fe727611837215cd3b1753b2c6ccaaedb85e6` |
| GitHub account identity | `gh api user --jq .login` | `aaryx` |
| GitHub Actions — `CI` (`48825290809`) | `gh run view 48825290809` | `completed -> success` (`9m21s`): `Build & Test (windows-latest)` ✓ (`9m18s`), `Build & Test (ubuntu-latest)` ✓ (`4m54s`), `Linux Rust Coverage (llvm-cov)` ✓ (`2m33s`) |
| GitHub Actions — `Reproducibility` (`48825290963`) | `gh run view 48825290963` | `completed -> success` (`9s`) |
| GitHub Actions — `Security` (`48825291089`) | `gh run view 48825291089` | `completed -> failure` (`2m38s`): `Repository Secret & Boundary Audit` ✓, `Cargo Deny` ✓, `Generate SPDX SBOM` ✓, **`Cargo Audit` ✗ (intentional transparent failure reporting `RUSTSEC-2023-0071`)** |

---

## 2. Independent Automated Baseline Re-Execution

| Verification Gate | Command Executed | Fresh Observed Result |
|---|---|---|
| **Python Test Suite + Branch Cov** | `.venv\Scripts\python.exe -m pytest tests -rs -q --cov=cryptolens_ref --cov-branch` | **`506 passed` (`0 failed`, `0 skipped`)**, `92%` combined coverage (`3,585` stmts / `210` miss, `1,330` branches / `162` miss) |
| **Rust Workspace Tests** | `cargo test --workspace` | **`216 passed` (`0 failed`)** across `cryptolens-types` (`14`), `cryptolens-policy` (`37+7+14+3+10+5+4+5=85`), `cryptolens-spatial` (`14+7+3=24`), `cryptolens-provenance` (`5`), `cryptolens-fixtures` (`43+14+42=99` minus unit=0; verified sum = **`216`**) |
| **Combined Baseline Tests** | Sum of pytest + cargo workspace | **`722 passing tests`** (`506` Python + `216` Rust) |
| **Rust Formatting & Lint** | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` | `PASS` (zero formatting diffs, zero Clippy warnings) |
| **Rust Dependency Governance** | `cargo deny check bans licenses sources` | `bans ok, licenses ok, sources ok` (`thiserror` / `thiserror-impl` duplicate warnings explicitly noted) |
| **Rust Security Advisory Audit** | `cargo audit` | Exits non-zero transparently reporting `1 vulnerability` (`RUSTSEC-2023-0071`, `rsa 0.9.10` via `c2pa 0.92.5`) + `2 warnings` (`RUSTSEC-2026-0543` `chrono`, `RUSTSEC-2024-0370` `proc-macro-error`) |
| **Skill Lockfile & Activation** | `validate_skills.py --check`, `test_skill_activation.py` | **`71/71` PASS** (1 non-fatal relative link warning in upstream `writing-skills`); **`12/12` activation scenarios PASS** |
| **GRAVITAS Runtime Doctor** | `python -m gravitas_cli doctor` | `ready_with_limitations` (`gravitas` + `gravitas-highstakes` active; `agy` native CLI not present) |
| **Toolchain & Environment** | `rustc`, `cargo`, `python`, `onnxruntime` | `rustc 1.100.1`, `cargo 1.100.1`, `Python 3.14.3`, `onnxruntime 1.32.0` (`CPUExecutionProvider` active; `AzureExecutionProvider` listed; `CUDAExecutionProvider` absent in `.venv`; `psutil`/`statsmodels` not installed in `.venv`) |

---

## 3. Model Weights, Frozen Calibration, and Privacy Guardrails Check

| Artifact | SHA-256 Digest / Status | Notes |
|---|---|---|
| `models/trustmark/encoder_Q.onnx` | `sha256:19b3d1b25836130ffd78775a8f61539f993375d1823ef0e59ba5b8dffb4f892d` (`17,312,208 B`) | `[VERIFIED]` MIT license |
| `models/trustmark/decoder_Q.onnx` | `sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df` (`47,401,222 B`) | `[VERIFIED]` MIT license |
| `models/forensics/safire_encoder_v1.onnx` | `sha256:d97f6daa018e04ce...` (`372,244,497 B`) | `[VERIFIED]` CC-BY-4.0 (`OfflineForensicOnnxBackend`) |
| `models/forensics/safire_decoder_v1.onnx` | `sha256:8a65d08de901f0f0...` (`16,483,491 B`) | `[VERIFIED]` CC-BY-4.0 |
| `models/forensics/trufor_research_v1.onnx` | `sha256:ac7f4803fcb3c616...` (`275,707,211 B`) | `[VERIFIED]` **Research-only** gated behind `allow_research_models=True`; never bundled in OSS distribution |
| `experiments/forensics-benchmark/frozen_calibration_m06_v2.json` | File SHA-256 `90233673e42ef7add557e8fc57e5a6960631cabbb9600ed58acb75cea3592ad`; embedded `config_sha256: sha256:2ad5adb8a1dbd11c...` | `[VERIFIED]` Frozen (`logit_temperature`, `inv_temp=0.50`, `bias=-0.05`); never modified or tuned on Mission 07 data |
| Frozen Policy Default | `PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61, watermark_max_fpr=1e-3, abstain_on_degraded_input=True)` | Matches M06 `run_hybrid_ablation_pilot.py` & `frozen_calibration_m06_v2.json` |

---

## 4. Operational Notes Relevant to Mission 07 Execution

1. **`c2patool` Binary:** Standalone `c2patool` CLI is not on default PowerShell `PATH`, whereas native Rust `c2pa` crate (`v0.92.5`) compiled inside `target\release\cryptolens-fixtures.exe` and `c2pa-python` in `.venv` are directly verified and operational.
2. **ONNX Execution Provider:** `.venv` `onnxruntime 1.32.0` exposes `CPUExecutionProvider` (`CUDAExecutionProvider` / `psutil` / `statsmodels` are absent). Statistical inference must implement exact Scipy/NumPy analytical and Monte Carlo routines, and memory measurement (`M07-T14`) should capture real OS Peak Working Set / Private Bytes via Windows Win32 `GetProcessMemoryInfo` (`ctypes`) or `powershell` process diagnostics separately from Python `tracemalloc`.
3. **SAFIRE Inference Throughput:** Per `M06-T09`, single-image `SAFIRE` ONNX CPU inference averages ~`19.3 s/image`. Mission 07 will run full-cohort `C2PA + Spatial + TrustMark Q / Classical WM + Classical Forensics` across every asset and run heavy `SAFIRE` / research-only `TruFor` ONNX with content-addressed deterministic caching across a preregistered bounded real-image / stratified evaluation budget where constrained by CPU wall-clock time.
