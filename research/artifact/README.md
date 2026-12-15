# CRYPTOLENS — Independent Research Artifact Reproduction Guide (`M12-T30`)

This guide reproduces CRYPTOLENS's core scientific conclusions, schemas, cross-language parity, and benchmark statistics from a clean isolated workspace without relying on hardcoded mock tables or stale local caches.

## 1. Quick Smoke Reproduction (`< 60s`, Offline-Safe)

Executes deterministic Rust + Python core suites, schema validation (`16` Draft 2020-12 JSON schemas), `M07` sealed hypothesis re-derivation (`sha256:ce1337...`), and isolated clean-temp reproduction checks:

```powershell
.\.venv\Scripts\python.exe scripts\reproduce_mission12_clean.py --mode smoke
```

## 2. Full Computational Reproduction (`CPU`, Pre-Requisites: Locked ONNX Weights + Offline `data/raw/`)

Re-runs `M12` sealed matched-coverage re-analysis, `E1` C2PA `c2pa-rs` CLI suite (`40` fixtures), `E4` TrustMark Q multi-image suite (`30`+`30`), `E3` genuine moving CC0 video evaluation (`72` clips), and regenerates manuscript figures cleanly inside an isolated staging directory:

```powershell
.\.venv\Scripts\python.exe scripts\reproduce_mission12_clean.py --mode full
```

## 3. Reproducibility Classification
1. **Source Reproducibility:** Verified — deterministic seeds (`20261213`, `20261215`), locked `Cargo.lock`, `requirements-ci.txt`, `web/package-lock.json`, and `models/model-lock.json`.
2. **Scientific Reproducibility:** Verified — re-running `run_confirmatory_stats.py` and `run_m12_sealed_reanalysis.py` over immutable sealed predictions reproduces identical Holm–Bonferroni verdicts (`H1/H2` confirmed, `H3` null preserved) and confidence intervals.
3. **Bit-for-Bit Binary Reproducibility:** Not claimed across heterogeneous OS hosts; per-artifact `SHA256SUMS` are verified inside release & artifact bundles.
