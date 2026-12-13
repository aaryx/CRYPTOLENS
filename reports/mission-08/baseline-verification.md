# CRYPTOLENS — Mission 08 Baseline & Repository Integrity Report (`M08-T01`, `M08-T04`)

**Verification Date:** `2026-12-13`  
**Verified Commit:** `55b0f50063b66150a209b35ce2824911f832141b` (`HEAD == origin/main`)  
**Authorized Repository & Account:** `https://github.com/aaryx/CRYPTOLENS.git` (GitHub API login verified: `aaryx`)  
**Primary Skills Applied:** `gravitas`, `audit-context-building`, `writing-plans`, `verification-before-completion`, `cryptolens-research-integrity`, `cryptolens-reproducibility`  
**Task Status:** **`PASS [VERIFIED]`** (All baseline gates reproduced locally prior to Mission 08 edits; Mission 07 frozen protocol and `1,140`-item `sealed_predictions_v1.jsonl` verified intact.)

---

## 1. Host Platform, Toolchain & Hardware Inventory

| Component | Verified Value (Observed in Session) | Notes / Limitations |
|---|---|---|
| **Operating System** | Windows 11 (`win32`, x86_64) | File checkout uses `CRLF` on flagged JSON artifacts unless normalized (`M08-T02`) |
| **System Memory & GPUs** | `~8 GB` system RAM target; `NVIDIA GeForce RTX 3050 Laptop GPU` (`4096 MiB` VRAM, driver `610.91` / `32.0.16.1091`) + `AMD Radeon(TM) Graphics` (`512 MiB`) | `CUDAExecutionProvider` not installed in CPU `.venv` `onnxruntime` |
| **Rust Toolchain** | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)` | Targets installed: `x86_64-pc-windows-msvc`, `wasm32-unknown-unknown` |
| **WASM Tooling** | `wasm-pack 0.15.1` | Standalone `wasm-opt` binary not preinstalled globally; `c2patool` binary absent on `PATH` |
| **Python & ONNX Runtime** | Python `3.14.3` (`.venv`), `onnxruntime 1.32.0` (`AzureExecutionProvider`, `CPUExecutionProvider`) | `requirements-ci.txt` excludes `matplotlib`/`psutil`/`skimage` cleanly |
| **Node.js & Browser** | `node v24.14.1`, `npm 11.11.0`, Google Chrome `158.0.8127.109` | Default headless probe without interactive WebGPU flags reported `hasGpu: true`, `adapter: null` (`Phase D` tests interactive GPU execution explicitly) |

---

## 2. Repository & Baseline Verification Results (`55b0f50`)

| Check | Command | Observed Result |
|---|---|---|
| **Git Tree & Auth** | `git status --short --branch`, `gh api user --jq .login` | Clean `## main...origin/main`; authenticated as `aaryx` |
| **Python Baseline Tests** | `.\.venv\Scripts\python.exe -m pytest tests -rs -q` | Exit `0` (`72*7 + 68 = 572` tests, zero failures, 1 pre-existing Pillow decompression-bomb warning test) |
| **Rust Workspace Tests** | `cargo test --workspace --quiet` | Exit `0` (**`216` passed**, `0` failed across all 5 workspace crates) |
| **Rust Formatting & Clippy** | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` | Exit `0` (`fmt=0`, `clippy=0`) |
| **Cargo Deny** | `cargo deny check bans licenses sources` | Exit `0` (`bans ok, licenses ok, sources ok`; duplicate-version warnings reported explicitly) |
| **Cargo Audit** | `cargo audit` | Exit `1` — transparently reports **`RUSTSEC-2023-0071`** (`rsa 0.9.10`), **`RUSTSEC-2026-0543`** (`chrono 0.4.45`), **`RUSTSEC-2024-0370`** (`proc-macro-error 1.0.4`) |
| **Skill Lockfile & Routing** | `validate_skills.py`, `test_skill_activation.py` | **`71/71` PASS** (`1` non-fatal relative link warning in upstream `writing-skills`); **`12/12`** activation scenarios PASS |
| **Model Artifact Lock** | `models/model-lock.json` | Holds pinned SHA-256 digests (`trustmark/encoder_Q.onnx`, `decoder_Q.onnx`, `safire_*`, restricted `trufor_*`) |

---

## 3. Existing Codebase Inventory

- **Rust Workspace (`Cargo.toml`, `unsafe_code = "forbid"`):** `crates/cryptolens-types`, `crates/cryptolens-spatial`, `crates/cryptolens-policy`, `crates/cryptolens-provenance`, `crates/cryptolens-fixtures`.
- **Standalone WASM & Fuzz Crates (excluded from default workspace):** `experiments/wasm-c2pa-probe/` (C2PA + spatial probe with LTO release profile), `fuzz/` (`5` Linux libFuzzer targets).
- **Python Reference Engine (`src/cryptolens_ref/`):** Evidence model, reconciliation `v1`/`v2`, dependency graph, spatial Merkle proof verification, TrustMark Q / DCT-QIM watermarking, offline provenance registry, classical + ONNX forensic localization (`SAFIRE`, `TruFor`), and orchestrator (`orchestrator.py`).
- **GitHub Workflows (`.github/workflows/`):** `ci.yml`, `security.yml`, `reproducibility.yml`, `fuzz.yml`.

---

## 4. Preservation of Mission 07 Scientific Evidence (`M08-T04`)

1. **Frozen Protocol & Lock Integrity Verified:**
   - `experiments/mission-07/config/frozen_protocol.json`: `LF` checked out, SHA-256 = `c1af751d5cc2d4705aa6f5c9ecc0740fe3b83ae65d2d3d29bb0839ba2190b20e` (matches `experiments/mission-07/results/sealed_predictions_v1.lock.json` `frozen_config_sha256` verbatim).
   - `experiments/mission-07/results/sealed_predictions_v1.jsonl` (`1,140` items): SHA-256 = `sha256:ce1337100509bbdab836ef60a11aa59a9f445bd87eb494f2a6bc955e3c0f0d5c` (matches `sealed_predictions_v1.lock.json` verbatim).
   - **Chronology & Lock Finding:** In commit `0bfaf51` (`2026-12-13`), `frozen_protocol.json` recorded `"file_sha256": "90233673e42ef7add557e8fc57e5a6960631cabbb9600ed58acb75cea3592ad5"` for `experiments/forensics-benchmark/frozen_calibration_m06_v2.json` alongside its canonical embedded digest `"sha256:2ad5adb8a1dbd11c0dfc9cb078074ef92fa367caed6487df1814a4ee61a28ee8"`. That raw file SHA-256 captured the Windows `CRLF` working-tree checkout (`w/crlf` while git index stored `i/lf`). Wait-free preservation guarantees **no M07 protocol threshold, sample size, `190` clusters, `1,140` sealed assets, cohort strata, or H1/H2/H3 outcomes were altered**.
2. **Strict Separation Rule for Mission 08:** Zero images or clusters from `data/raw/m07_*` or `datasets/mission-07/` will be used for M08 optimization, ONNX profiling, quantization tolerance tuning, or tiling validation.
