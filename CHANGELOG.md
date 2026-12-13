# Changelog

All notable research and engineering milestones of CRYPTOLENS are recorded chronologically here. No stable production release has been published yet.

## [Mission 09: CHRONOS] - 2026-12-13

### Bounded Short-Video Provenance, ISO-BMFF Verification & Spatiotemporal Tamper Localization
- **Pure-Rust Bounded BMFF Contract & Inspector (`M09-T03`–`T04`):** Added `#![forbid(unsafe_code)]` crate [`crates/cryptolens-video/`](./crates/cryptolens-video) supporting monolithic H.264/AVC MP4 containers (`ftyp`, `mvhd`, `moov`, `trak`, `tkhd`, `mdhd`, `hdlr`, `stsd`/`avcC`, `stts`, `ctts`, `stsc`, `stsz`, `stco`/`co64`, `stss`, `mdat`, `uuid`, `moof`, `sinf`), explicit `VideoSupportStatus` separation (`Supported`, `Unsupported`, `Malformed`, `ResourceLimitExceeded`, `PartiallyVerified`, `SuccessfullyVerified`), and bounded `Mp4WebCodecsIndex` extraction.
- **Video C2PA BMFF Verification, Research Signing & Experimental Temporal Merkle Commitments (`M09-T06`–`T08`):** Extended `cryptolens-provenance` with `MediaFormat::Mp4` (`c2pa.hash.bmff.v3`, `verify_video_c2pa_bytes`) and `cryptolens-fixtures` (`inspect-video`, `verify-video`, `sign-video`, `temporal-commit`, `temporal-verify`). Implemented domain-separated `cryptolens.temporal.merkle.v1` sequence commitments explicitly scoped as exact-decode fragile (`survives_lossy_recompression=false`).
- **No-GPL Streaming Decode, Adaptive Sampling & Qualitative Video Reconciliation (`M09-T05`, `M09-T09`–`T19`):** Implemented `src/cryptolens_ref/video/` (`decoder.py`, `sampling.py`, `temporal_forensics.py`, `spatiotemporal.py`, `fusion_video.py`) and Draft 2020-12 [`schemas/video-verification-report.v1.schema.json`](./schemas/video-verification-report.v1.schema.json) enforcing zero-shell subprocess bounds, URI protocol rejection, `UNKNOWN_UNSAMPLED` gaps across `uniform`/`keyframe`/`scene_aware`/`dense_bounded`, benign confounder alternatives, conflict codes `VCF-01`–`VCF-05`, and unconditional `calibrated_video_score = null`. Documented honest negative audit (`M09-T15`) confirming zero suitable `<50 MB` permissive pretrained manipulation ONNX checkpoints exist off-the-shelf without custom training or restricted weights.
- **Browser Video WASM + WebCodecs Audit Timeline (`M09-T20`–`T21`):** Added 4 video endpoints to `experiments/wasm-c2pa-probe/` (12 total WASM exports) and WebCodecs `VideoDecoder` backpressure/disposal + interactive timeline chip seek UI in `web/`, verified offline in HeadlessChrome `158` (`6` decoded frames in `5.96 ms`, `9.94 ms` C2PA BMFF check, `0` external requests, exact native/WASM Node parity).
- **Source-Disjoint Confirmatory Benchmark, Resource Matrix, Fuzzing & Mutation Gate (`M09-T22`–`T30`):** Built disjoint `240`-clip video corpus (`N=6` `dev` procedural clusters × 8; `N=16` natural/scientific `skimage.data` confirmatory clusters × 12) cleanly catching CA `KeyUsage` and cut-pair bugs on `dev` prior to sealing confirmatory (`Holm p = 0.000252` MVR `0.0000` vs `0.4167`/`0.0833`; `scene_aware` tIoU `0.3665` vs `0.2709`/`0.2701`, Holm `p = 0.0127`/`0.0151`; `benign_static_hold` `0.9375` review rate disclosed honestly). Measured `131.2–366.5 MiB` OS Peak WS (`480p`–`1080p` 30s), `108.95 ms` `1080p` cancel latency, `0.0000` BER across `CRF 18/23/28/35` for per-frame `TrustMark Q`, added Linux libFuzzer target `fuzz_bmff_parser`, killed **`12/12` (`100%`)** M09 security mutants, and extended CI/reproducibility workflows. Inherited `RUSTSEC-2023-0071`/`2026-0543`/`2024-0370` remain intentionally unsuppressed and hardware WebGPU remains `BLOCKED / NOT_VERIFIED`.

## [Mission 08: FORGEMESH] - 2026-12-13

### Capability-Aware Runtime, Production Rust-to-WASM Core & Arena-Free Bounded Inference
- **Mission 07 Closure & Ubuntu CI Remediation (`M08-T01`–`M08-T04`):** Fixed GitHub Actions Ubuntu CI run `49080165407` CRLF/LF digest sensitivity in `tests/test_m07_benchmark_and_stats_integrity.py`, preserved frozen Mission 07 confirmatory hashes untouched, and transparently documented unresolved upstream `RUSTSEC-2023-0071` (`rsa`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` (`proc-macro-error`) without suppression.
- **Capability Descriptor & Resource-Bounded Scheduler (`M08-T05`–`M08-T06`):** Implemented `cryptolens.runtime_capability.v1` and `cryptolens.execution_plan.v1` across Rust (`crates/cryptolens-types/src/runtime.rs`, `crates/cryptolens-policy/src/scheduler.rs`, CLI `schedule-plan`) and Python (`src/cryptolens_ref/runtime/`), supporting `FAST` / `BALANCED` / `DEEP_RESEARCH` profiles, explicit `implies_authenticity=false` on skipped stages, and `Microsoft WARP` / `SwiftShader` anti-spoofing.
- **Eight-Endpoint `-Oz` Rust-to-WASM Core & Browser Worker (`M08-T07`–`M08-T12`, `M08-T21`):** Extended `experiments/wasm-c2pa-probe/` (`-26.86%` raw `.wasm` / `-9.43%` gzip via `-Oz`), built strictly local zero-CDN Web Worker verification lab (`web/` with COOP/COEP + single-thread fallback, `AbortController`, WebCrypto SHA-256 verification, and `onnxruntime-web@1.31.1`), verified exact Chrome `158` native parity (`0` external requests, `0` console/page errors), enabled `tensorReuse` (`123.48 ms -> 101.29 ms`), and recorded RTX 3050 hardware WebGPU honestly as **`BLOCKED / NOT_VERIFIED`**.
- **Arena-Free Session Tuning, Tiling & Disjoint Dev Benchmarks (`M08-T13`–`M08-T20`):** Built disjoint 12-cluster (57-item) M08 CC0 dev corpus (`datasets/mission-08/dev-corpus-manifest.json`), disabled ORT arenas + added `unload_all()` (`TruFor` `-50.36%` private bytes & `-17.42%` paired median latency; `SAFIRE` `-86.87%` steady WS & `6.11x` CPU speedup), added `run_trufor_tiled` (`2048px` peripheral splice recovery `0.94–0.999` vs `0.03–0.04` crop), rejected `TrustMark` ORT-opt/INT8 failures, validated `TruFor` INT8 (`-54.6%` disk, `0.0058` image MAE), killed **`14/14` (`100%`)** M08 security mutants, and enforced WASM/Chrome parity in `.github/workflows/ci.yml` (`browser-and-wasm`).

## [Mission 07: VERITAS] - 2026-12-13

### Confirmatory Empirical Benchmarking, Statistical Integrity & Uncertainty Correction
- Audited and disambiguated preregistered endpoints pre-data (`research/methodology/{hypothesis-traceability-matrix.md, protocol-integrity-audit.md, preregistration-deviations.json}`): separated `MVR_MAJOR_FULL` ($N_{\text{total}}$) from `SELECTIVE_RISK_COVERED` ($N_{\text{covered}}$) and clarified per-cluster evaluation independence (`experiments/mission-07/power-analysis/verify_power.py`, reproducing `0.8419` paired McNemar power at $N=150$ and `0.9375` at $N=180$).
- Acquired a license-verified, pHash-deduplicated corpus (`scripts/acquire_m07_datasets.py`, `datasets/mission-07/dataset-manifest.json`) totaling **`190` independent source clusters** (`160` Wikimedia CC0 natural photographs + `10` disjoint BSD-0 `skimage` + `20` isolated procedural ISP domain-shift controls), `15` upstream `contentauth/c2pa-rs` fixtures, and `4` non-redistributable `TruFor` research check samples.
- Conducted fairness audit (`baseline-fairness-audit.md`) adding `calibrated_crypto_gated_v2` (fixing `0.62 -> 0.61` drift and PKI/Spatial hard gating) alongside all 8 legacy baselines.
- Executed blinded hash-locked 4-signal E2E inference across all **`1,140` real-pixel cohort assets** (`sealed_predictions_v1.lock.json`) plus a **`300`-image `15`-regime adversarial transformation sweep** and stratified neural checks (`TruFor` `[RESEARCH-ONLY]` `N=40` nat + `N=20` proc; `SAFIRE` `CC-BY-4.0` `N=8` nat).
- Evaluated confirmatory Holm–Bonferroni family tests ($m=5, \alpha=0.05$) on $N=170$ natural/public clusters: confirmed **`H1a/b/c`** (`MVR 0.0049` vs `0.1108`/`0.3333`, $p < 10^{-12}$) and **`H2`** (`FPR_BENIGN 0.0000` with exact Clopper–Pearson `[0.0000, 0.0215]` vs `0.1793`, $p = 4.66 \times 10^{-10}$), while preserving **`H3` null** (`0.0402 vs 0.0382`, $p=1.0$), `5` residual MVR cases, `TruFor` `80%` procedural FPR (`RR-M07-03`), `50%`-crop watermark collapse (`0/20`), and real OS Peak Working Set (`4.30 GB` SAFIRE vs `220 MB` tracemalloc).
- Expanded automated suite to **`788` passing tests** (`572` Python + `216` Rust, `+66` net new Mission 07 integrity tests) and killed **`18/18` (`100%`)** targeted benchmark-integrity mutants (`scripts/run_m07_mutation_campaign.py`).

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
