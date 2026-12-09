# CRYPTOLENS — MISSION 04: SIGNUM CLOSURE REPORT
**Status Classification:** `READY WITH CONDITIONS` (for Mission 05)  
**Lead Researcher:** Aaryan Singh | **Workspace:** `D:\Project\CRYPTOLENS` | **Branch:** `main`  

---

## 1. Mission 04 Executive Summary

Mission 04 (**SIGNUM**) implemented, benchmarked, and adversarially tested CRYPTOLENS's **offline robust digital watermarking and provenance-recovery subsystem**, integrated without score averaging into both the Python reference engine (`src/cryptolens_ref/`) and the native Rust policy library (`crates/cryptolens-policy/`).

All 17 work packages (`M04-T01` .. `M04-T17`) executed cleanly inside Mission 04 boundaries: zero passive CV/TruFor training (`Mission 05`), zero production MV3 extension packaging (`Mission 06`), zero changes to `D:\Project\Skills` (`31` central directories untouched), zero untracked `.onnx` model binaries (`*.onnx` ignored via `.gitignore`), and zero committed private keys.

---

## 2. Quantified Verification Baseline (Mission 03 -> Mission 04)

| Gate / Metric | Mission 03 Baseline | Mission 04 Closing Result | Delta / Status |
|---|---|---|---|
| **Total Automated Tests** | `329` (`171` Py + `158` Rs) | **`460`** (`265` Py + `195` Rs) | **`+131` net new tests** (`>= 120` target met) |
| **Rust Differential Watermark Parity** | — | **`14 / 14` passed** ([test_watermark_policy_parity.py](file:///d:/Project/CRYPTOLENS/tests/differential/test_watermark_policy_parity.py)) | Full `Py <-> Rust` parity |
| **Python Branch + Statement Coverage** | `100%` core (`94%` combined) | **`93%` combined** (`100%` core policy/types/trust; `99%` `reconciliation.py`) | Zero statement misses in core |
| **Targeted Security Mutation Campaign** | `32` spatial mutants | **`33 / 34` killed (`97.06%`)**, `0` invalid (`1` surviving: `M04-PY-05`) | Exceeded `>= 30` mutant gate |
| **Rust Code Quality (`fmt` & `-D warnings`)** | Pass | **PASS** (`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`) | Clean |
| **Project Skills Validation & Routing** | `71 / 71`, `12 / 12` | **`71 / 71` PASS** (`1` benign link warning), **`12 / 12` activation scenarios PASS** | `31` central skills preserved |
| **Gravitas Runtime Doctor** | `true` | **`gravitas_core_detected: true`**, `SHA-256: 88a85aec...` | Verified |

---

## 3. Core Architecture, Implementation & Experimental Evidence

### 3.1 Model Selection & Supply-Chain Integrity (`M04-T02`, `M04-T03`)
- Audited upstream `adobe/trustmark` (`4c60b9fdb4125fca3001f0803e6890a6b55371ac`), `facebookresearch/watermark-anything` (`2c08af04`), `vpsg-research/LIDMark` (`dc52fa4a`, face-only), `facebookresearch/videoseal` (`f12875a9`), and `Fernandez2023StableSignature`.
- Selected **Adobe TrustMark Variant Q ONNX** (`MIT` code & weights, Opset 17, `external_data_used: false`, zero PyTorch/`CWE-502` pickle deserialization), pinned in [models/model-lock.json](file:///d:/Project/CRYPTOLENS/models/model-lock.json):
  - `encoder_Q.onnx`: `17,312,208` bytes, `sha256:19b3d1b25836130ffd78775a8f61539f993375d1823ef0e59ba5b8dffb4f892d`
  - `decoder_Q.onnx`: `47,401,222` bytes, `sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df`

### 3.2 Payload Codec, Classical Baseline & Real Learned Integration (`M04-T04`..`T07`)
- Formalized watermark threats (`TH-WM-01..14`) and invariants (`INV-WM-01..09`) in [watermark-threat-model.md](file:///d:/Project/CRYPTOLENS/docs/threat-model/watermark-threat-model.md) and [watermark-security-invariants.md](file:///d:/Project/CRYPTOLENS/docs/architecture/watermark-security-invariants.md).
- Implemented pure-Python BCH ECC & strict v1 locator framing (`40/61/68/75` net bits in 100-bit latent; reserved `namespace_id=0` rejected; schema trailer aliasing prevented) in [payload.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/payload.py).
- Built non-cryptographic comparison baseline [classical.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/classical.py) (`6/6` pilot match) and offline TrustMark backend [backend.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/backend.py) (`creator_opt_in=True`, SHA-256 lock check, `24M` pixel cap, non-finite logit fail-closed guard).

### 3.3 Offline Provenance Registry, Hybrid Signing & Recovery (`M04-T08`, `M04-T09`)
- Built [registry.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/watermark/registry.py) enforcing `CWE-22` path confinement, canonical `record_sha256` & `manifest_sha256` integrity checks, anti-overwrite locator protection, explicit `IDENTIFIER_AMBIGUOUS` reporting (`INV-WM-06`), and fail-closed offline `c2pa.Reader` re-verification of recovered manifests (`INV-WM-04`).
- Executed the **13-step non-circular Creator Signing Pipeline** across 5 modes ([hybrid_signing_results.json](file:///d:/Project/CRYPTOLENS/experiments/hybrid-creator-signing/hybrid_signing_results.json)): Full Hybrid yielded C2PA Trusted (`[]` failures), TrustMark recovered (`1fa14458a8f8`), `ALL_TILES_INTACT` (`16/16`), and Rust CLI `VERIFIED_PROVENANCE`. Stripping C2PA and re-encoding as JPEG `Q=90` recovered `RECOVERED_PROVENANCE_VALIDATED` alongside `candidate_matches_reference_bytes: false` (`CURRENT_ASSET_BINDING_MISMATCH`), with `0` private keys stored on disk.

### 3.4 Calibration, `16x54` Robustness Suite, ONNX Parity & Privacy (`M04-T10`..`T15`)
- **Calibration ([detection-reliability-report.md](file:///d:/Project/CRYPTOLENS/reports/mission-04/detection-reliability-report.md)):** `calibration_split` (`N=12 pos / 18 neg`) froze logit margin threshold **`5.794`**. On disjoint `heldout_eval_split` (`N=20 pos / 30 neg`), observed `TPR = 1.0` (`[0.8316, 1.0]`) and `FPR = 0.0` (`[0.0, 0.1157]`, margins `10.885–11.828` vs `0.039–0.360`). Upper-bound CI caveat (`<= 11.57%`) explicitly preserved.
- **`16x54` Robustness & Transplantation ([watermark-benchmark-report.md](file:///d:/Project/CRYPTOLENS/reports/mission-04/watermark-benchmark-report.md)):** TrustMark Q recovered **`47 / 54`** conditions (`87.0%`, failing on `C19` 60% center crop, `C22` 70% corner crop, `C24–C26` `>=5°` rotations, and `C42–C43` noise `sigma >= 18`) vs **`19 / 54`** (`35.2%`) for Classical DCT-QIM. Clean PNG `PSNR = 44.64 dB`, `SSIM = 0.9943`; white-box residual transplantation was caught via **`16 / 16` spatial tile mismatch**; peak process RSS was **`651.64 MiB`**.
- **ONNX & Browser Probe ([onnx-parity-report.md](file:///d:/Project/CRYPTOLENS/reports/mission-04/onnx-parity-report.md), [browser-inference-feasibility.md](file:///d:/Project/CRYPTOLENS/reports/mission-04/browser-inference-feasibility.md)):** Native CPU thread parity `0.0` diff (`0` bit flips); FP16 input diff `0.004105` (`0` flips); headless Chromium (`145.0.7632.116`) confirmed `wasm_supported=true`, `wasm_simd_probe=true`, `webgpu_api_present=true`, and **`adapter_acquired=false`** (hardware WebGPU unverified headless).
- **Zero-Egress Privacy Canary ([watermark-privacy-assessment.md](file:///d:/Project/CRYPTOLENS/reports/mission-04/watermark-privacy-assessment.md)):** `0` outbound HTTP requests observed across encode/decode/registry recovery/`cryptolens-fixtures.exe reconcile-json`.

### 3.5 Conflict-Aware Reconciliation & Security Defects Fixed (`M04-T14`, `M04-T16`)
- Added `CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH`, `REFERENCE_RECORD_UNTRUSTED` (`UNTRUSTED_SIGNER`), `IDENTIFIER_AMBIGUOUS` (`INV-WM-06`), `Failed` backend axis mapping (`WATERMARK_UNSUPPORTED_OR_NOT_RUN`), and `INV-WM-04` traces identically across [reconciliation.py](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/reconciliation.py) and [reconcile.rs](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/reconcile.rs).
- Identified and resolved 3 real defects during testing (`SEC-M04-01..03`): `CF-07` `minItems: 2` schema guard, uncaught `c2pa.Reader` exception in `verify_recovered_record`, and `Failed` watermark masking as `NO_WATERMARK_DETECTED`.

---

## 4. Residual Conditions Carried Forward (`READY WITH CONDITIONS`)

1. **`RUSTSEC-2023-0071` (`rsa v0.9.10` via `c2pa 0.92.5`):** Retained transparently unsuppressed in `deny.toml`; CRYPTOLENS signing uses `ES256` exclusively.
2. **`M04-PY-05` Single Surviving Mutation (`33/34`):** Sub-byte trailing zero-padding invariant in `decode_bitstream_trustmark`; documented openly as an edge boundary alongside 5-bit truncated parity.
3. **Resolution-Dependent Logit Margin Attenuation (`RISK-M04-01`):** `1024x1024` TrustMark Q median margin (`6.499`) warrants resolution-stratified calibration thresholds in Mission 05 (`[calibration-report]`).
4. **Hardware WebGPU Verification Deferred (`RISK-M04-04`):** Verified CPU ONNX & Chromium WASM-SIMD only; real GPU WebGPU execution deferred to Mission 06.
5. **Broken Host WSL2 Debian:** Untouched; Linux `cargo-fuzz`/ASan remains gated to CI/Linux hosts.

---

## 5. Mission 04 Deliverables Index

- **Code & Schemas:** `src/cryptolens_ref/watermark/*`, `src/cryptolens_ref/reconciliation.py`, `crates/cryptolens-policy/src/reconcile.rs`, `schemas/watermark-{payload,registry-record}.v1.schema.json`, `scripts/acquire_watermark_models.py`, `models/model-lock.json`
- **Specs, Threat Model & Research:** `docs/{threat-model,specifications,architecture}/watermark-*`, `docs/architecture/offline-provenance-registry.md`, `research/{literature,models,prior-art,methodology}/*`, `research/bibliography/references.bib`
- **Experiments:** `experiments/{watermarking/classical-baseline,watermark-calibration,watermark-robustness,hybrid-creator-signing,onnx-watermark-parity,native-privacy}/`
- **Tests:** `tests/test_watermark_tdd.py`, `tests/test_m04_watermark_adversarial_and_unit.py`, `tests/differential/test_watermark_policy_parity.py`, `crates/cryptolens-policy/tests/watermark_reconciliation_tests.rs`
- **Reports:** `reports/mission-04/{baseline-revalidation,provenance-recovery-report,detection-reliability-report,watermark-benchmark-report,onnx-parity-report,browser-inference-feasibility,watermark-privacy-assessment,security-findings,research-risk-register,skill-execution-matrix,mission-05-brief,mission-04-closure-report}.md`, `watermark-mutation-results.json`, `verification-evidence.json`, `skill-utilization-log.jsonl`
