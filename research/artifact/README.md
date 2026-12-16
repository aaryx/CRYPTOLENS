# CRYPTOLENS — Independent Research Artifact Reproduction Guide (`M12-T30` / Audited `M12.1`)

This guide documents **exactly** what `scripts/reproduce_mission12_clean.py` reproduces versus what dedicated repository commands execute separately, avoiding any conflation between sealed-prediction reanalysis and full detector/software rebuilds.

## 1. Isolated Clean-Workspace Reproduction Script (`reproduce_mission12_clean.py`)

Copies `src/`, `schemas/`, `datasets/`, locked `experiments/` manifests, `research/methodology/`, and reanalysis scripts into an isolated temporary directory (`tempfile.TemporaryDirectory`) without modifying the main repository:

- **`--mode smoke` (Offline-Safe, ~10–15 s)**:
  1. Validates all `16` Draft 2020-12 JSON schemas in `schemas/`.
  2. Verifies the immutable Mission 07 `sealed_predictions_v1.jsonl` SHA-256 lock (`sha256:ce1337...`) and Mission 09 frozen video protocol SHA-256 lock (`14c20ca2...`).
  3. If `data/raw/m07_cohort_ground_truth.json` exists locally, copies it into the temporary workspace and re-executes `scripts/run_m12_sealed_reanalysis.py` to re-derive `m12_sealed_reanalysis.json` (`n=945` matched MVR `0.004233`) deterministically.
  *(Note: `--mode smoke` does **NOT** run `cargo test`, `pytest`, or neural/video detector inference.)*
- **`--mode full` (`~15 s`, Requires Built Release Binary `cryptolens(.exe)`)**:
  1. Executes all `--mode smoke` checks cleanly inside the temporary workspace.
  2. Runs `target/release/cryptolens(.exe) capabilities --json` from the isolated workspace and verifies `hardware_accelerated_verified == false`.
  *(Note: `--mode full` does **NOT** re-download raw datasets, re-build Rust binaries, rerun external tracks `E1`–`E4`, or regenerate figures/tables.)*

```powershell
.\.venv\Scripts\python.exe scripts\reproduce_mission12_clean.py --mode smoke
.\.venv\Scripts\python.exe scripts\reproduce_mission12_clean.py --mode full
```

## 2. Separate Commands for Complete Verification & Detector Reruns

| Objective | Exact Repository Command | Prerequisite / External Input |
|---|---|---|
| **Clean Rust Rebuild & Tests (`250` tests)** | `cargo test --workspace` and `cargo build --release -p cryptolens-cli -p cryptolens-fixtures` | Rust 1.100.1+ toolchain + `Cargo.lock` |
| **Python Core Suite (`609` `tests/`)** | `$env:PYTHONPATH='src'; .\.venv\Scripts\python.exe -m pytest tests -rs -q` | `.venv` matching `requirements-ci.txt` |
| **External Dataset Acquisition (`E1`–`E3`)** | `.\.venv\Scripts\python.exe scripts\acquire_m12_external_benchmarks.py` | Network access (`c2pa-rs`, HF `CocoGlide`, Wikimedia CC0) + `ffmpeg` |
| **External Detector Reruns (`E1`–`E4`)** | `.\.venv\Scripts\python.exe scripts\run_m12_external_evaluations.py --tracks E1 E2 E3 E4` | `data/raw/m12_*` + locked ONNX weights (`models/model-lock.json`) |
| **Win32 Perf & Zero-Egress Probe** | `.\.venv\Scripts\python.exe scripts\run_m12_e2e_perf.py` | Built release CLI + `data/raw/m12_c2pa_full/` + ONNX weights |
| **Vector Figures & LaTeX Tables** | `.\.venv\Scripts\python.exe scripts\generate_m12_figures.py` & `generate_m12_tables.py` | Existing `experiments/mission-{07,08,09,12}/*.json` |
| **LaTeX PDF Compilation** | `tectonic -X compile research\paper\main.tex` & `supplementary-material.tex` | Tectonic `0.17.0` + generated figures/tables |

## 3. Reproducibility Classification

1. **Source & Schema Reproducibility (`[VERIFIED]`):** Deterministic lockfiles (`Cargo.lock`, `requirements-ci.txt`, `web/package-lock.json`, `models/model-lock.json`), `16` Draft 2020-12 schemas, and clean-temp `reproduce_mission12_clean.py`.
2. **Statistical & Post-Hoc Reanalysis Reproducibility (`[VERIFIED]`):** Re-running `run_confirmatory_stats.py` and `run_m12_sealed_reanalysis.py` over immutable sealed predictions reproduces identical Holm–Bonferroni verdicts (`H1a`, `H1b`, `H2` confirmed; `H3` null preserved), exact numerators (`4/945` vs `5/1,020`), and bootstrap CIs.
3. **Cross-Architecture Bit-for-Bit Binary Reproducibility (`[NOT CLAIMED]`):** Compiler binaries, CPU ONNX FP32 kernels, and font caches vary across OS targets; cryptographic evidence/receipt canonical JSON outputs and artifact SHA-256 digests (`research/artifact/CHECKSUMS.sha256`) are verified instead.
