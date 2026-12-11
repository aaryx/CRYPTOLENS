# Changelog

All notable research and engineering milestones of CRYPTOLENS are recorded chronologically here. No stable production release has been published yet.

## [Mission 06: NEXUS] - 2026-12-11

### Phase A — GitHub Publication & DevSecOps (`de013aa`..`a8ded07`)
- Reconciled local Missions 00–05 history with `origin/main` (`Apache-2.0` `LICENSE`, `47538f7`) without destructive rewriting.
- Added publication audits (`reports/publication/`), `NOTICE`, `CITATION.cff`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, comprehensive `README.md`, and SHA-pinned `.github/workflows/{ci,security,fuzz,reproducibility}.yml`.
- Remediated cross-platform CRLF/LF line-ending skill hashes (`sha256_dir_lf` in `scripts/validate_skills.py` & `skills.lock.json`) and security-scanner false-positive prose literal in `reports/publication/initial-publication-audit.md`.

### Phase B — Formal Paraconsistent Fusion, Orchestrator & Frozen M07 Protocol
- Implemented Belnap 4-valued paraconsistent claim ontology (`schemas/claim-graph.v2.schema.json`), bounded cycle-safe corroboration DAG (`dependency_graph.{py,rs}`), discrepancy taxonomy v2, and asymmetric non-concealment abstention (`fusion_v2.{py,rs}`) with full Python/Rust `reconcile-v2-json` parity (`71/71` differential tests, `576` exhaustive model states).
- Built sequential zero-egress four-signal orchestrator (`src/cryptolens_ref/orchestrator.py`), LOO-Cluster-CV passive calibration audit + watermark resolution stratum audit (`frozen_calibration_m06_v2.json`), 66-scenario / 63-cluster cross-signal adversarial casebook, 8-baseline / 7-ablation pilot (`0.0000` MVR, `1.0000` conflict detection, `0.0385` selective risk), `32/32` M06 security mutants killed (`100%`), expanded Rust fuzz target (`fuzz_reconcile.rs`), and frozen confirmatory Mission 07 `N>=150`-cluster protocol (`722` total passing tests: `506` Python + `216` Rust).

## [Mission 05: SPECTRA] - 2026-12-11 (Local Commits `2107bfe`, `fd4957c`)
- Remediated `M04-PY-05` test coverage and fixed `SEC-M05-01` offline registry soft-binding verification against signed active C2PA manifests (`src/cryptolens_ref/watermark/registry.py`).
- Converted pinned SafeTensors checkpoints (`TruFor-Swift-MLX` nonprofit research-only, `SAFIRE-Swift-MLX` Apache-2.0/CC-BY-4.0) to Opset 17 ONNX offline without pickle (`models/model-lock.json`).
- Implemented five classical forensic analyzers, canonical `FORENSIC_CANON_V1` preprocessing, calibrated localization states, four-signal reconciliation (`CF-08`, `CF-09`), and Python/Rust parity (`583` total tests, `32/32` M05 mutants killed, zero HTTP/socket egress in canary).

## [Mission 04: SIGNUM] - 2026-12-10 (`e3c1fc3`, `6ad9095`, `d8969c1`)
- Implemented real offline TrustMark Variant Q ONNX watermarking, BCH(100,61,5) locator payload codec, Classical DCT-QIM baseline, offline provenance registry, combined C2PA+Spatial+Watermark creator signing, and `CF-07` policy parity (`460` tests).

## [Mission 03: SPATIUM] - 2026-12-09 (`2b40702`, `8235213`, `6258442`)
- Added `crates/cryptolens-spatial` deterministic Merkle tile commitment and selective/full proof verification engine, canonical image profile, and `cryptolens.spatial.commitment.v1` C2PA assertion binding (`329` tests).

## [Mission 02: AXIOMA] - 2026-12-09 (`15a5f1e`..`9130d69`)
- Built 4 Rust workspace crates (`cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, `cryptolens-fixtures`), bounded JPEG/PNG ingestion, native `c2pa-rs` adapter, offline PKI trust policy, WASM probe, libFuzzer Linux harnesses, and Rust/Python parity (`207` tests).

## [Mission 01] - 2026-12-08 (`5a64e3d`, `1ac5500`)
- Formalized evidence ontology, reconciliation policy, Draft 2020-12 schemas, Python reference engine (`src/cryptolens_ref/`), and Rust/WASM/C2PA toolchain recovery (`100` tests).

## [Mission 00] - 2026-12-07 (`85c98f8`)
- Established `AGENTS.md`, `RESEARCH_CHARTER.md`, `SECURITY.md`, `RESEARCH_ETHICS.md`, 71 verified local skills (`skills.lock.json`), verified bibliography, and preliminary threat model.
