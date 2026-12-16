# M12-T31 & M12.1-T10: Reproducibility Verification (`ATLAS` / `SCRIPTOR`)

- **Task ID**: `M12-T31` (Audited under `M12.1-T10`)
- **Status**: `COMPLETED` (`[VERIFIED]`)
- **Primary Skills**: `cryptolens-reproducibility`, `verification-before-completion`, `cryptolens-research-integrity`
- **Artifacts**:
  - [reproduce_mission12_clean.py](file:///d:/Project/CRYPTOLENS/scripts/reproduce_mission12_clean.py)
  - [CHECKSUMS.sha256](file:///d:/Project/CRYPTOLENS/research/artifact/CHECKSUMS.sha256)
  - [research/artifact/README.md](file:///d:/Project/CRYPTOLENS/research/artifact/README.md)
  - [research/evaluation/README.md](file:///d:/Project/CRYPTOLENS/research/evaluation/README.md)

## 1. Exact Operational Scope of `reproduce_mission12_clean.py`

1. **`--mode smoke`**: Copies `src/`, `schemas/`, `datasets/`, locked `experiments/` manifests, `research/methodology/`, and reanalysis scripts to a clean temp directory; verifies all `16` Draft 2020-12 JSON schemas; checks `sealed_predictions_v1.jsonl` (`sha256:ce1337...`) and Mission 09 protocol SHA-256 (`14c20ca2...`); and—when `data/raw/m07_cohort_ground_truth.json` is present—re-executes `scripts/run_m12_sealed_reanalysis.py` to confirm `n=945` matched MVR `0.004233`. It does **not** rerun Rust/Python unit test suites or neural/video detector pipelines.
2. **`--mode full`**: Runs everything in `--mode smoke` plus executes `target/release/cryptolens(.exe) capabilities --json` in the isolated workspace, verifying `hardware_accelerated_verified == false`. It does **not** re-acquire external media, recompile Rust targets, regenerate figures/tables, or rerun external tracks `E1`–`E4` (those invoke dedicated scripts listed in [research/artifact/README.md](file:///d:/Project/CRYPTOLENS/research/artifact/README.md)).

## 2. Distinction Among Three Reproducibility Tiers

1. **Source & Software Reproducibility (`[VERIFIED]`):** Verified separately via `cargo test --workspace` (`250` Rust tests), `pytest tests` (`609` tests), `Tectonic 0.17.0` PDF compilation (`main.pdf`, `supplementary-material.pdf`), MV3 extension E2E (`0` external requests), and `reproduce_mission12_clean.py`.
2. **Statistical & Post-Hoc Sealed-Prediction Reproducibility (`[VERIFIED]`):** Running `reproduce_mission12_clean.py` re-computes `m12_sealed_reanalysis.json` (`4/945 = 0.004233` vs `112/945 = 0.118519`, full-cohort `5/1,020`, `75` abstentions, `38` covered selective errors) identically from frozen sealed outputs. External detector tracks (`E1`–`E4`) require offline `data/raw/` media described in `datasets/mission-12/external-benchmark-manifest.json` and `acquire_m12_external_benchmarks.py`.
3. **Cross-Architecture Bit-for-Bit Binary Identity (`[NOT CLAIMED]`):** Executables and CPU FP32 ONNX tensors differ across OS/toolchain builds; canonical JSON evidence serialization and `research/artifact/CHECKSUMS.sha256` track byte integrity where applicable.
