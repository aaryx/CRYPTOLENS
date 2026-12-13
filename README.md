# CRYPTOLENS

> **Verify Provenance. Localize Tampering. Preserve Trust.**  
> *Never assume authenticity. Establish evidence, verify integrity and communicate uncertainty.*

**Research Lead:** Aaryan Singh · **Repository:** [`aaryx/CRYPTOLENS`](https://github.com/aaryx/CRYPTOLENS) · **License:** [Apache-2.0](./LICENSE) (see [NOTICE](./NOTICE) for dual-licensed `MIT OR Apache-2.0` Rust crates, `CC-BY-SA-4.0` upstream skills, and excluded external model weights)

---

## 1. Project Title

**CRYPTOLENS**: *A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision*

## 2. Project Tagline

**Verify Provenance. Localize Tampering. Preserve Trust.**

## 3. Research Status

| Track | Current Status (`Mission 00` – `Mission 08: FORGEMESH`) | Public Distribution Note |
|---|---|---|
| C2PA Provenance & Offline PKI Trust | **Implemented & Externally Checked** (`cryptolens-provenance`, `cryptolens-policy`) | Bounded JPEG/PNG ingestion + `c2pa-rs 0.92.5` + explicit trust anchors; verified on `15` upstream `c2pa-rs` fixtures |
| Authenticated Spatial Integrity | **Implemented & Benchmarked** (`cryptolens-spatial`) | SHA-256 domain-separated tile Merkle trees + full/selective proofs (`0.037 ms` in-process Rust median) |
| Robust Watermark Recovery & Offline Registry | **Implemented & Tuned** (`cryptolens_ref.watermark`, `web/src/worker.ts`) | BCH(100,61,5) locator + offline registry + `TrustMark Q` ONNX (`101.3 ms` warm Chrome ORT WASM via `tensorReuse`) |
| Passive Forensic Localization | **Session-Tuned & Tiled** (`cryptolens_ref.forensics`) | Classical suite + arena-free `SAFIRE` (`6.11x` CPU speedup, transient `3.70 GB` peak WS) & `TruFor` (`[RESEARCH-ONLY]`, `run_trufor_tiled` recovers `2048px` splices) |
| Paraconsistent Hybrid Evidence Fusion (`NEXUS v2`) | **Confirmatory Benchmarked (`M07`)** (`fusion_v2`, `dependency_graph`, `orchestrator`) | `H1` & `H2` confirmed across `N=170` natural/public source clusters ($p < 10^{-12}$ Holm); **`H3` selective-risk null ($p=1.0$) disclosed honestly** |
| Runtime Capability Scheduler & Browser WASM Core | **Implemented & CI-Gated (`M08`)** (`cryptolens-types`, `cryptolens-policy`, `wasm-c2pa-probe`, `web/`) | `FAST` / `BALANCED` / `DEEP_RESEARCH` deterministic planner + 8-endpoint `-Oz` WASM core (`6.05 MB`); exact Chrome `158` parity verified |
| Hardware WebGPU Browser Inference | **Implemented Wrapper; Host Gate `BLOCKED / NOT_VERIFIED`** | Adapter probing + Microsoft `WARP` / `SwiftShader` anti-spoofing + `device.lost` fallback verified; host Chrome `158` exposed `null` / `WARP` instead of RTX 3050 |
| Packaged Chrome MV3 Extension & Video BMFF | **Planned (`Mission 09+`)** | MV3 packaging, permissive `<50 MB` OSS localizer, and BMFF temporal forensics scheduled beyond M08 |

> [!IMPORTANT]
> CRYPTOLENS is a **research-first engine**. It does **not** ship a stable production CLI release, hosted verification API, or packaged Chrome extension yet, never claims hardware WebGPU speedup on software adapters (`WARP`/`SwiftShader`), and never treats cryptographic validity as proof of real-world event truthfulness (`Rule 6`) or courtroom admissibility (`Rule 19`).

---

## 4. Problem Statement

Modern media verification splits across disconnected approaches that fail independently:

1. **Pure cryptographic provenance (C2PA)** detects byte modification accurately when credentials remain attached, yet metadata stripping removes manifests cleanly (`NO_PROVENANCE != TAMPERED`), historical parent-ingredient failures can be hidden behind valid current signatures, and standard root hashes alone do not localize *which* pixel region changed.
2. **Stand-alone robust watermarking** recovers identifiers after recompression, yet short payloads cannot carry self-contained PKI chains and remain vulnerable to watermark transplantation unless bound cleanly to authenticated spatial or manifest assertions.
3. **Passive computer vision / forensic detectors** localize splices without sidecars, yet trigger domain-shift false positives (`80%` authentic procedural FPR observed on `TruFor` in M07), miss peripheral high-res splices under naive `512px` center-cropping (`0.030–0.039` score), and hoard gigabytes of native OS commit memory (`3.89–5.51 GB` under default ONNX Runtime arenas on `8 GB` laptops).

## 5. Scientific Objectives

- **Preserve epistemic separation:** Represent cryptographically verified facts, signer assertions, PKI trust state, exact pixel commitments, watermark locators, statistical forensic anomalies, and skipped/unsupported checks as strictly typed evidence (`7` classes; skipped stages always record `implies_authenticity = false`).
- **Eliminate arbitrary score averaging (`Rule 16`):** Reconcile signals via Belnap 4-valued claim states (`SUPPORTED`, `OPPOSED`, `BOTH`, `NEITHER`), a cycle-safe corroboration DAG, and conflict rules `CF-01`–`CF-09`.
- **Maintain local-first zero-egress privacy (`Rule 11`):** Enforce strict `offline_strict` mode in Rust/Python and strict same-origin CSP (`default-src 'self'`, zero CDN scripts) in browser Web Workers.
- **Measure performance & hardware honestly (`Rule 13`):** Separate Python `tracemalloc` from native `Win32 GetProcessMemoryInfo`, keep M08 optimization strictly disjoint from M07 confirmatory clusters, reject bloated/broken quantized models, and block software GPU spoofing.

## 6. Main Capabilities

| Capability | Classification | Implementation Module |
|---|---|---|
| Bounded JPEG/PNG Ingestion & Magic-Byte Validation | **Implemented** | [`crates/cryptolens-provenance`](./crates/cryptolens-provenance) |
| Native `c2pa-rs` Verification & Offline PKI Trust Engine | **Implemented** | [`crates/cryptolens-provenance`](./crates/cryptolens-provenance), [`crates/cryptolens-policy`](./crates/cryptolens-policy) |
| Authenticated Spatial Tile Merkle Commitments & Proofs | **Implemented** | [`crates/cryptolens-spatial`](./crates/cryptolens-spatial), [`spatial.py`](./src/cryptolens_ref/spatial.py) |
| Combined C2PA + Spatial Assertion Signing CLI | **Implemented** | [`crates/cryptolens-fixtures`](./crates/cryptolens-fixtures) |
| Capability Descriptor & `FAST`/`BALANCED`/`DEEP_RESEARCH` Scheduler | **Implemented (`M08`)** | [`runtime.rs`](./crates/cryptolens-types/src/runtime.rs), [`scheduler.rs`](./crates/cryptolens-policy/src/scheduler.rs), [`src/cryptolens_ref/runtime/`](./src/cryptolens_ref/runtime) |
| Production 8-Endpoint `-Oz` WASM Core & Zero-CDN Browser Worker Lab | **Implemented (`M08`)** | [`experiments/wasm-c2pa-probe/`](./experiments/wasm-c2pa-probe), [`web/`](./web) |
| TrustMark Variant Q ONNX (`+ tensorReuse`) & Classical DCT-QIM Watermarking | **Implemented (external weights)** | [`src/cryptolens_ref/watermark/`](./src/cryptolens_ref/watermark), [`web/src/worker.ts`](./web/src/worker.ts) |
| Arena-Free Tiled Forensics & Zero-Pickle ONNX Backend (`SAFIRE` / `TruFor`) | **Implemented (external weights)** | [`backend.py`](./src/cryptolens_ref/forensics/backend.py), [`src/cryptolens_ref/forensics/classical/`](./src/cryptolens_ref/forensics/classical) |
| Paraconsistent Belnap v2 Fusion & Four-Signal Orchestrator | **Implemented** | [`fusion_v2.py`](./src/cryptolens_ref/fusion_v2.py), [`orchestrator.py`](./src/cryptolens_ref/orchestrator.py) |
| Hardware WebGPU Acceleration | **Probed; Host Gate `BLOCKED / NOT_VERIFIED`** | [`web/src/capabilities.ts`](./web/src/capabilities.ts) |
| Chrome MV3 Extension & Video BMFF Pipeline | **Planned (`Mission 09+`)** | See [`mission-09-brief.md`](./reports/mission-08/mission-09-brief.md) |

---

## 7. System Architecture & Backend Selection

### 7.1 Diagram 1 — Hybrid Evidence & Capability-Aware System Architecture

```mermaid
flowchart LR
    M["Untrusted JPEG / PNG Media"] --> ING["Bounded Ingestion & Canonical Profile"]
    ING --> CAP["Capability Probe & Resource Scheduler (FAST / BALANCED / DEEP_RESEARCH)"]
    CAP --> C2PA["Signal 1: C2PA + Offline PKI (Native Rust or WASM)"]
    CAP --> SPATIAL["Signal 2: Spatial Tile Merkle Verifier (Native Rust or WASM)"]
    CAP --> WM["Signal 3: Watermark Decoder & Signed Registry (TrustMark Q)"]
    CAP --> PASSIVE["Signal 4: Passive Forensics (Classical / Tiled TruFor / SAFIRE)"]

    C2PA --> NORM["Typed Evidence Normalization (7 Epistemic Classes)"]
    SPATIAL --> NORM
    WM --> NORM
    PASSIVE --> NORM
    CAP -->|"Skipped Stage (implies_authenticity=false)"| NORM

    NORM --> REC["Belnap 4-Valued Reconciliation + Corroboration DAG (fusion_v2)"]
    REC --> REP["Draft 2020-12 Uncertainty-Preserving Verification Report"]
```

### 7.2 Diagram 2 — Profile & Execution Backend Selection

```mermaid
flowchart TD
    INP["Candidate Image + User Profile"] --> ENV{"Execution Runtime?"}
    ENV -- "Native CLI / Python" --> FASTN{"Profile Selection"}
    ENV -- "Browser Web Worker" --> BPROB["Probe WebAssembly, SIMD, crossOriginIsolated & WebGPU"]

    FASTN -- "FAST" --> NFAST["C2PA + Spatial Merkle + Classical ELA (~19 ms Rust CLI / ~108 MB WS)"]
    FASTN -- "BALANCED" --> NBAL["Add SHA-256 TrustMark Q ONNX (`arena=off, 4T, unload_all`)"]
    FASTN -- "DEEP_RESEARCH" --> NDEEP["Opt-in High-Res Tiled TruFor (`RESEARCH-ONLY`) / SAFIRE (`CC-BY-4.0`)"]

    BPROB --> GPUQ{"Hardware Non-Software WebGPU?"}
    GPUQ -- "NVIDIA/AMD Hardware Verified" --> WGPU["Run Bounded ORT WebGPU (`NOT_VERIFIED on Host` -> `BLOCKED`)"]
    GPUQ -- "null / Microsoft WARP / SwiftShader" --> WSIMD{"crossOriginIsolated + SIMD?"}
    WSIMD -- "Yes" --> WTHR["Multi-Thread WASM-SIMD + Local ORT WASM (`tensorReuse=true`)"]
    WSIMD -- "No" --> WSGL["Single-Thread Safe WASM Fallback (`~47 ms init`)"]
```

---

## 8. Browser Worker Lifecycle & CPU/GPU Fallback

### 8.1 Diagram 3 — Zero-Egress Browser Web Worker Execution

```mermaid
sequenceDiagram
    participant UI as Browser UI Thread (main.ts)
    participant CLI as Worker Client (protocol.ts)
    participant W as Dedicated Web Worker (worker.ts)
    participant WASM as Rust/WASM Core (-Oz) + Local ORT
    UI->>CLI: verifyAsset(bytes, profile, AbortSignal)
    CLI->>CLI: Check pre-abort & bounded queue depth
    CLI->>W: Transferable ArrayBuffer postMessage (zero external network)
    W->>WASM: Probe capabilities & enforce ResourceLimits
    W->>WASM: Verify C2PA + Spatial + schedule_plan + reconcile_v2
    opt BALANCED / DEEP_RESEARCH + Local Model Selected
        W->>WASM: WebCrypto SHA-256 check against models/model-lock.json
        WASM-->>W: Execute local ONNX (`tensorReuse=true`) or reject tampering
    end
    W-->>UI: Structured JSON + RLE heatmap rendered cleanly via textContent
```

### 8.2 Diagram 4 — Deterministic CPU / GPU Fallback & Device-Loss Recovery

```mermaid
flowchart TD
    REQ["Requested Provider: WebGPU (Optional)"] --> AD["navigator.gpu.requestAdapter()"]
    AD -- "null" --> UNSUP["Record outcome=unsupported, fallback_from=webgpu -> WASM"]
    AD -- "Adapter Returned" --> SWCHK{"WARP, SwiftShader, llvmpipe, or isFallbackAdapter?"}
    SWCHK -- "Yes (e.g. Microsoft WARP)" --> REJ["Set is_software_renderer=true, hardware_accelerated_verified=false"]
    REJ --> UNSUP
    SWCHK -- "Hardware Verified" --> INIT["Acquire GPUDevice & Register device.lost"]
    INIT -- "Init / OOM Failure or device.lost" --> RECOV["Capture failure_reason -> Record runtime_failure -> Fallback to WASM"]
    INIT -- "Compute Succeeds" --> OK["Record outcome=successful_execution & actual_provider=webgpu"]
```

---

## 9. Bounded Model Lifecycle, Signing & Spatial Reference Flows

### 9.1 Diagram 5 — SHA-256 Model Lock & Sequential Stage Unload Lifecycle

```mermaid
flowchart LR
    PATH["Same-Origin / Local Lock Path Check (Anti-CWE-22)"] --> SHA["Compute & Verify Exact SHA-256 Digest"]
    SHA -- "Mismatch" --> ERR["Abort Load (`MODEL_HASH_MISMATCH`)"]
    SHA -- "Match" --> LIC{"Distribution Tier Check"}
    LIC -- "RESEARCH_ONLY without Opt-In" --> BLK["Fail Closed (`RESEARCH_ONLY_LICENSE_BLOCKED`)"]
    LIC -- "Permissive or Explicitly Opted-In" --> SESS["Create ORT Session (`intra_op=4, cpu_mem_arena=False`)"]
    SESS --> TILE["Run Single-Pass or Stride-384 Overlapping Tiles"]
    TILE --> DROP["Explicit `unload_session` / `unload_all()` Reclaims C++ Heap (`~101 MB` WS)"]
```

### 9.2 Combined Creator Signing & Watermark Recovery

1. **Creator Signing (`cryptolens-fixtures spatial-sign`):** Canonicalizes pixels (`rgba8-exif-baked-lossless-v1`), builds the domain-separated tile Merkle tree, embeds `cryptolens.spatial.commitment.v1`, optionally embeds signed `c2pa.soft-binding`, and signs with ES256.
2. **Spatial Verification (`spatial-verify` / WASM):** Differentiates verified unchanged tiles, proven region modification against authenticated leaf commitments (`mismatched_coords`), invalid proof paths, and unlocalizable root-only breaks.

---

## 10. Evidence Verification & Reconciliation Flow

### 10.1 Diagram 6 — End-to-End Paraconsistent Reconciliation Flow (`fusion_v2`)

```mermaid
flowchart TD
    REC["Typed EvidenceRecord[] (C2PA, Spatial, Watermark, Passive, Scheduler)"] --> DAG["Cycle-Safe Corroboration DAG (MAX_NODES=256, MAX_EDGES=512)"]
    DAG --> BEL["Belnap 4-Valued Per-Predicate Evaluation (SUPPORTED / OPPOSED / BOTH / NEITHER)"]
    BEL --> TAX["Evaluate Conflict Rules CF-01..CF-09 + Trust Violation Rules"]
    TAX --> HARD{"Hard Provenance / Spatial / Trust Violation?"}
    HARD -- "Yes" --> VIOL["Preserve Explicit Violation (`SPATIAL_VIOLATION`, `INVALID_PROVENANCE`, `UNTRUSTED_SIGNER`)"]
    HARD -- "No + Degraded / Contradicted / Skipped" --> ABST["Explicit `ABSTAIN` or `NEEDS_REVIEW` (Never Conceal Missing Evidence)"]
    HARD -- "No + Consistent Corroboration" --> VER["Emit `VERIFIED_PROVENANCE` or `LOW_ANOMALY_NO_PROVENANCE`"]
```

---

## 11. Local-First Offline Privacy Boundary

### 11.1 Diagram 7 — Zero-Egress Privacy Boundary (Native & Browser)

```mermaid
flowchart TB
    subgraph LocalBoundary["Strictly Offline Trust Boundary (Zero Outbound Egress)"]
        direction TB
        NAT["Native Rust CLI / Python Orchestrator (`offline_strict`)"]
        BWR["Chrome Web Worker (`default-src 'self'; connect-src 'self'; object-src 'none'`)"]
        VND["Vendored Runtime (`web/vendor/ort/`, `.wasm`) + Pinned `model-lock.json`"]
        NAT <--> VND
        BWR <--> VND
    end
    EXT["External Internet / CDNs / Remote C2PA URIs / OCSP-CRL / Telemetry"]
    LocalBoundary -. "BLOCKED (0 External Requests Verified in Playwright & Offline Canary Tests)" .- EXT
```

---

## 12. Technology Stack

- **Core Systems, Cryptography & WASM (`Rust 1.100.1+`, `wasm-pack 0.15.1`):** `c2pa = 0.92.5` (`rust_native_crypto`), `sha2`, `hex`, `image = 0.25.10`, `serde`, `thiserror`, `wasm-bindgen`, `-Oz` + `wasm-opt`, `#![forbid(unsafe_code)]`, `clippy::{unwrap_used,expect_used,panic} = "deny"`.
- **Browser Worker & Verification Lab (`TypeScript 7.0.2`, `Node.js`):** Strictly vendored `onnxruntime-web@1.31.1`, `playwright-core@1.66.0`, WebCrypto SHA-256 verification, zero runtime CDNs.
- **Reference Engine & Neural Execution (`Python 3.14.3`):** `jsonschema`, `cryptography`, `onnx` / `onnxruntime` (CPU arena disabled, `intra_op=4`), `numpy`, `scipy`, `scikit-learn`, `scikit-image`, `pillow`, `pytest`, `hypothesis`.
- **Supply Chain & Governance:** `cargo-audit`, `cargo-deny`, `71` SHA-256-locked skills in `skills.lock.json`, Draft 2020-12 JSON Schemas in [`schemas/`](./schemas).

## 13. Repository Structure

```text
CRYPTOLENS/
├── .agents/skills/       # 71 commit-pinned local skills (51 upstream + 20 custom cryptolens-*)
├── .github/              # Pinned CI (incl. Ubuntu browser-and-wasm), security, fuzz, repro workflows
├── crates/
│   ├── cryptolens-types/       # Core evidence records, policy config, runtime capabilities, canonical JSON
│   ├── cryptolens-policy/      # Offline PKI policy, Belnap v2 fusion, & capability-aware resource scheduler
│   ├── cryptolens-spatial/     # Canonical image profile & domain-separated tile Merkle engine
│   ├── cryptolens-provenance/  # Bounded JPEG/PNG ingestion, c2pa-rs adapter, research signing
│   └── cryptolens-fixtures/    # CLI oracle (verify, sign, spatial-*, reconcile-*, schedule-plan, bench)
├── experiments/
│   ├── wasm-c2pa-probe/        # 8-endpoint -Oz Rust-to-WASM verification crate
│   ├── mission-07/             # Frozen confirmatory corpus protocols, power analysis & predictions
│   └── mission-08/             # Dev optimization tolerances, OS memory/latency runners, plots & raw JSONs
├── web/                  # Strictly same-origin local browser verification lab, Worker & Playwright harness
├── src/cryptolens_ref/   # Python reference engine, runtime scheduler, watermarking & tiled forensics
├── schemas/              # Draft 2020-12 JSON Schemas (incl. runtime-capability.v1 & execution-plan.v1)
├── models/               # model-lock.json (ONNX/SafeTensors binaries excluded from Git via .gitignore)
├── datasets/             # Pilot (48), forensics (100), M07 (190 clusters) & M08 disjoint dev corpus (12 clusters)
├── scripts/              # Dev corpus builder, browser runner, mutation harnesses & skill validators
├── tests/                # Python unit, differential, schema, privacy, disjointness & WASM parity suites
├── docs/                 # Architecture ADRs (ADR-004), specifications & methodology docs
└── reports/              # Mission 00–08 audit, benchmark, mutation, peer review & publication reports
```

---

## 14. Installation & Environment Setup

```powershell
# 1. Clone & verify Rust workspace
git clone https://github.com/aaryx/CRYPTOLENS.git
cd CRYPTOLENS
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p cryptolens-fixtures

# 2. Provision isolated Python environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-ci.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .

# 3. Build 8-endpoint WebAssembly core & local browser lab (optional; requires wasm-pack + Node.js)
Push-Location experiments/wasm-c2pa-probe
wasm-pack build --target web --release
wasm-pack build --target nodejs --release --out-dir pkg-node
Pop-Location
Push-Location web
npm ci --no-audit --no-fund
npm run typecheck; npm run build; npm run prepare:assets
Pop-Location
```

## 15. Model Acquisition Instructions

Binary checkpoints (`*.onnx`, `*.safetensors`, `*.pth`) are **excluded from Git** (`Rule 14` & `CWE-502` zero-pickle policy). Expected digests live in [`models/model-lock.json`](./models/model-lock.json):

```powershell
# Watermarking (MIT / Apache-2.0: Adobe TrustMark Variant Q ONNX)
.\.venv\Scripts\python.exe .\scripts\acquire_watermark_models.py --acquire
.\.venv\Scripts\python.exe .\scripts\acquire_watermark_models.py --verify-only

# Passive Forensics (SAFIRE CC-BY-4.0 weights / TruFor GRIP-UNINA Nonprofit Research-Only)
.\.venv\Scripts\python.exe .\scripts\acquire_forensic_models.py --verify-only
```

## 16. Reproducible Quick-Start Examples

```powershell
# Run M08 capability scheduler differential check against Rust CLI
.\.venv\Scripts\python.exe -m pytest tests/test_m08_runtime_and_scheduler.py tests/test_m08_wasm_parity.py -v

# Start zero-egress browser verification lab locally (serve web/ via npm harness or Playwright check)
Push-Location web
node scripts/run_ts_security_tests.mjs
Pop-Location
$env:PYTHONPATH='src'; .\.venv\Scripts\python.exe .\scripts\run_m08_browser_and_wasm_bench.py standard
```

## 17. CLI Examples (`cryptolens-fixtures`)

```powershell
# Verify C2PA provenance offline with explicit research CA anchor
.\target\release\cryptolens-fixtures verify `
  --input .\experiments\c2pa-adversarial\fixtures\03_signed_trusted_research.jpg `
  --anchors .\experiments\c2pa-adversarial\anchors\research_ca_public.crt `
  --research-profile

# Compute deterministic bounded execution schedule JSON
.\target\release\cryptolens-fixtures schedule-plan --input .\scheduler_request.json

# Verify candidate against C2PA + Spatial Merkle proof bundle
.\target\release\cryptolens-fixtures spatial-verify-c2pa `
  --candidate .\cand.png --reference .\ref.png --proof .\proof.json --research-profile
```

## 18. Testing Instructions

```powershell
# Full Rust checks & workspace tests (223 tests across 5 crates)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p cryptolens-fixtures

# Full Python + differential + stats + WASM parity + disjointness suite
.\.venv\Scripts\python.exe -m pytest tests -rs -v --cov=cryptolens_ref --cov-branch

# Skill lockfile, routing, TS security & targeted mutation gates
.\.venv\Scripts\python.exe .\scripts\validate_skills.py --check
.\.venv\Scripts\python.exe .\scripts\test_skill_activation.py
.\.venv\Scripts\python.exe .\scripts\run_m08_mutation_campaign.py
```

---

## 19. Verified Experimental Results (`Mission 00` – `Mission 08: FORGEMESH`)

### 19.1 Mission 08 Measured Runtime, Memory, WASM & Parity Summary (`Disjoint Dev Corpus: 12 Clusters / 57 Items`)

| Optimization / Runtime Axis | Baseline Measurement | Optimized / M08 Measurement | Measured Effect / Verdict |
|---|---|---|---|
| **Rust WASM Core (`experiments/wasm-c2pa-probe`, 8 endpoints)** | `--no-opt`: `8,273,446 B` (`2,499,443 B` gzip9) | **`-Oz` (`wasm-opt`)**: **`6,051,468 B`** (`2,263,764 B` gzip9) | **`-26.86%` raw** (`-9.43%` gzip9); exact native C2PA/Spatial/`v2` parity |
| **Paired Fast-Path (`N=10` C2PA+Spatial PNGs)** | Python orchestrator `FAST`: `29.97 ms` median | Native Rust CLI `19.07 ms` (`0.64 ms` C2PA / `0.037 ms` Spatial in-process); Chrome WASM `108.5 ms` total | **`1.571x` CLI speedup** (Wilcoxon $p = 0.00195$); `0` Chrome external requests |
| **Browser ORT WASM (`TrustMark decoder_Q.onnx` on Chrome `158`)** | `tensorReuse = false`: `123.48 ms` (COOP/COEP) / `133.55 ms` (Vulkan probe) | **`tensorReuse = true`**: **`101.29 ms`** / **`99.79 ms`** | **`-17.97%` / `-25.28%` latency reduction**; identical logit outputs; `MODEL_HASH_MISMATCH` tamper blocked |
| **Hardware WebGPU (Host Chrome `158` on RTX 3050)** | `navigator.gpu.requestAdapter()` | `null` or `Microsoft WARP` (`arch="warp"`, `isFallbackAdapter=false`) | **`BLOCKED / NOT_VERIFIED`** — WARP rejected cleanly (`is_software_renderer=true`); WASM fallback verified |
| **TruFor (`[RESEARCH-ONLY]`, `N=12` Paired Dev Images)** | Unoptimized (`1T`, arena on): `8,019.2 ms` median; `958.1 MB` Peak WS (`2,158 MB` Private) | **Tuned FP32 (`4T`, arena off)**: **`6,622.5 ms`** (`-17.42%`, $p=0.000488$); **`702.8 MB` Peak WS** (`-26.65%`), `1,071 MB` Private (`-50.36%`) | **`0.0` MAE**; **Dynamic INT8**: `119.3 MB` (`-54.6%` disk), **`5,728.7 ms`** (`-28.56%`, $p=0.0342$), `0.00584` img MAE (`PASS`) |
| **TruFor High-Res Peripheral Splices (`2048x1536`)** | Center-crop `512px`: **`0.0390`** / **`0.0304`** (Missed) | **Sliding `512px` stride-`384` (`20` tiles)**: **`0.9992`** (`0.930 F1`) / **`0.9395`** (`0.809 F1`) | Recovers peripheral splices cleanly at `745.9 MB` Peak WS (`~100–108s` CPU) |
| **SAFIRE (`CC-BY-4.0`) Session Tuning** | `100,849.6 ms` median; `3,784.5 MB` steady WS / `5,510 MB` Private | **`16,514.3 ms` median** (`intra_op=4, arena=off`); **`497.1 MB` steady WS** / `1,210 MB` Private | **`6.11x` faster (`-83.6%`)**, **`-86.87%` steady WS**, identical `0.8879` F1 (transient `3.70 GB` peak WS remains) |
| **Sequential Stage Unload (`TrustMark -> TruFor`)** | Co-resident: `1,080.5 MB` steady WS (`2,295.5 MB` Private) | **`unload_all()`**: **`100.8 MB` steady WS** (`712.0 MB` Peak WS) | **`-90.67%` resident WS**, **`-65.91%` Private Bytes** |
| **TrustMark CPU ORT-Opt & INT8** | `decoder_Q.onnx`: `45.21 MB`, `30.74 ms` | `ort_opt`: `90.38 MB`, `37.84 ms`; `int8`: `INVALID_GRAPH` (`tensor(float16)`) | **Both Rejected cleanly (`Rule 13`)** |

| Latency Comparison Across Runtimes (`M08-T19`) | Native OS Memory Profile (`GetProcessMemoryInfo`) | Speed vs Accuracy Pareto Frontier |
|---|---|---|
| ![M08 latency comparison](./experiments/mission-08/plots/fig1_latency_comparison.png) | ![M08 OS memory bounds](./experiments/mission-08/plots/fig2_os_memory_bounds.png) | ![M08 Pareto frontier](./experiments/mission-08/plots/fig3_pareto_speed_vs_accuracy.png) |

### 19.2 Mission 07 Confirmatory Empirical Benchmark ($N = 170$ Independent Natural + Public Source Clusters, $1,020$ Assets)

| Comparator (`M07-T10`, Frozen `threshold=0.61`) | `MVR_MAJOR_FULL` $\downarrow$ | Coverage | `SELECTIVE_RISK` $\downarrow$ | `CONFLICT_DET` $\uparrow$ | `FPR_BENIGN` $\downarrow$ | Holm-Adjusted vs `v2` |
|---|---:|---:|---:|---:|---:|---|
| **`cryptolens_v2_nexus_abstain`** *(Proposed)* | **`0.0049`** `[0.0010, 0.0098]` | `0.9265` | `0.0402` `[0.0286, 0.0521]` | **`0.7401`** `[0.6743, 0.8000]` | **`0.0000`** *(CP $\le 0.0215$)* | Reference (`5/170` clusters any-MVR) |
| `calibrated_crypto_gated_v2` *(Fairness-hardened)* | `0.1108` `[0.0990, 0.1225]` | `0.9441` | `0.1755` `[0.1553, 0.1951]` | `0.0000` | `0.0000` | **`H1b` Confirmed** ($p < 10^{-12}$) |
| `simple_rule_based_fusion` | `0.1108` `[0.0990, 0.1225]` | `0.6520` | `0.1955` `[0.1600, 0.2330]` | `0.0000` | **`0.1793`** `[0.1247, 0.2380]` | **`H2` Confirmed** ($p = 4.66 \times 10^{-10}$) |
| `ablation_without_abstention` *(Forced `coverage=1.0`)* | `0.0049` | `1.0000` | **`0.0382`** | `0.7401` | `0.0000` | **`H3` NULL** ($p = 1.0000$ cluster Wilcoxon) |

---

## 20. Security Assumptions & Unsuppressed Upstream Advisories

- `ExecutionMode::OfflineStrict` / strict same-origin CSP prohibit remote manifest URIs, OCSP/CRL fetches, CDN scripts, and external telemetry (`0` external requests confirmed in Playwright).
- Software GPU rasterizers (`Microsoft WARP`, `SwiftShader`, `llvmpipe`) are explicitly rejected by capability verification and never elevate `hardware_accelerated_verified`.
- **Transparent Upstream Advisory Disclosure (`M08-T03`):** Transitive [`RUSTSEC-2023-0071`](https://rustsec.org/advisories/RUSTSEC-2023-0071) (`rsa 0.9.10` via `c2pa`), `RUSTSEC-2026-0543` (`chrono 0.4.45`), and `RUSTSEC-2024-0370` (`proc-macro-error`) remain **intentionally unsuppressed** in `deny.toml` and `.github/workflows/security.yml` ([`security-advisory-assessment.md`](./reports/mission-08/security-advisory-assessment.md)).

## 21. Research Limitations

- **Hardware WebGPU `[BLOCKED / NOT_VERIFIED]`:** Automated Chromium `158` exposed either no adapter or `Microsoft WARP` (`arch="warp"`); discrete RTX 3050 WebGPU execution remains unverified in browser CI/host runs.
- **High Transient `SAFIRE` Peak & `[RESEARCH-ONLY]` `TruFor` Licensing:** `SAFIRE` still spikes to `3.70 GB` OS Working Set during ViT encoding (`DEEP_RESEARCH` only), and `TruFor` FP32/INT8 remain excluded from commercial OSS redistribution (`RESEARCH_ONLY_LICENSE_BLOCKED`).
- **CPU Localization Latency & M07 Null Preserved:** Tiled high-res `TruFor` scans take `~100–108s` on CPU, and M07 `H3` selective-risk null ($p = 1.0$) remains unchanged.

## 22. Development Roadmap

- **Missions 00–08 (`[VERIFIED]` except HW WebGPU `[BLOCKED]`):** Foundation, C2PA + PKI, spatial Merkle proofs, TrustMark watermarking, passive forensics, GitHub CI/Security publication, formal Belnap v2 fusion, `N=190` confirmatory study, capability scheduler, `-Oz` WASM core, zero-CDN Web Worker lab, arena-free memory bounds, tiled forensics & Ubuntu CI remediation complete.
- **Mission 09+ (`[PROPOSAL]`):** Compact `<50 MB` permissive (`Apache-2.0`/`MIT`) localizer, verified hardware WebGPU matrix, packaged Chrome MV3 extension, BMFF video forensics, and upstream `c2pa-rs` / `rasn` RustSec upgrades ([`mission-09-brief.md`](./reports/mission-08/mission-09-brief.md)).

## 23. Citation Instructions

See [`CITATION.cff`](./CITATION.cff) for software citation metadata:

```bibtex
@software{Singh2026CRYPTOLENS,
  author = {Singh, Aaryan},
  title  = {CRYPTOLENS: A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision},
  year   = {2026},
  url    = {https://github.com/aaryx/CRYPTOLENS}
}
```

## 24. Contributing Guidelines

Contributions are welcome under [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md), and [`RESEARCH_CHARTER.md`](./RESEARCH_CHARTER.md). Never open PRs containing secrets, private imagery, binary model weights, or unverified claims.

## 25. License and Third-Party Notices

- Repository license: **[Apache License 2.0](./LICENSE)** (`crates/*` dual-licensed `MIT OR Apache-2.0`; Python modules `MIT`).
- See **[`NOTICE`](./NOTICE)** for mandatory third-party notices, skill licenses, and excluded model restrictions (`GRIP-UNINA` Nonprofit-Only `TruFor`).

## 26. Author Information

- **Author & Lead Researcher:** Aaryan Singh ([`@aaryx`](https://github.com/aaryx))
- **Security Reporting:** Private GitHub Security Advisories at [`aaryx/CRYPTOLENS/security`](https://github.com/aaryx/CRYPTOLENS/security) (see [`SECURITY.md`](./SECURITY.md))
