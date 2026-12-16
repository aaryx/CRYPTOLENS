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

| Track | Current Status (`Mission 00` – `Mission 11: BASTION (v0.3.0-preview)`) | Public Distribution Note |
|---|---|---|
| Shared Product Engine & Schemas (`cryptolens-engine`) | **Hardened & Audited (`M11`)** | Draft 2020-12 `cryptolens.audit_report.v1.1` (`10`-state detector enum + `executed` bool) + fail-closed `cryptolens.evidence_bundle.v1` |
| Standalone Offline Native CLI (`cryptolens`) | **Hardened Standalone (`M11`)** (`17.01 MiB`, `14.49–17.08 ms`) | `inspect`, `verify`, `batch`, `capabilities`, `models`, `creator`, `report verify-bundle --require-signature --expected-signer`, `doctor` |
| Packaged Chromium MV3 Extension & Workspace | **Hardened & Pruned (`-49.90%`, `M11`)** | `48.46 MiB` unpacked (`22` files) / `12.82 MiB` `.zip`; `data:image/svg+xml` blocked; strict `["activeTab","contextMenus","storage"]`; `0` net requests |
| Non-Custodial Creator Signing & Soft Binding | **Hardened (`M11`)** (`SPKI` + noclobber) | Encrypted PKCS#8 PEM + leaf-cert SPKI match; `symlink_metadata` + `hard_link` noclobber; receipt-first commit |
| C2PA Provenance & Offline PKI Trust | **Implemented & Externally Checked** (`cryptolens-provenance`, `cryptolens-policy`) | Bounded JPEG/PNG/MP4 ingestion + `c2pa-rs 0.92.5` (`c2pa.hash.bmff.v3` + hard bindings) & explicit trust anchors |
| Authenticated Spatial & Temporal Integrity | **Hardened (`M11`)** (`cryptolens-spatial`, `cryptolens-video`) | SHA-256 tile Merkle proofs + bounded `temporal.merkle.v1` (`1..=18000` sequential `frame_index` check) |
| Short-Video BMFF, Adaptive Sampling & Forensics | **Hardened & Benchmarked (`M09`, `M11`)** | Pure-Rust `#![forbid(unsafe_code)]` BMFF (`stsz`/`stsc` bounds) + no-GPL `ffprobe` (`LC_ALL=C`, URI/symlink checks) + `VCF-01, VCF-02, VCF-04, VCF-05` |
| Robust Watermark Recovery & Offline Registry | **Implemented & Tuned** (`cryptolens_ref.watermark`, `web/src/worker.ts`) | BCH(100,61,5) locator + offline registry + `TrustMark Q` ONNX (`101.3 ms` Chrome ORT WASM; `0.0000` H.264 CRF 18–35 video BER) |
| Passive Forensic Localization | **Session-Tuned & Hardened (`M08`, `M11`)** | Classical ELA/Haar default + arena-free `SAFIRE` / `TruFor` (`[RESEARCH-ONLY]`) with symlink, `.data` sidecar & SHA-256 checks |
| Paraconsistent Hybrid Evidence Fusion (`NEXUS v2`) | **Confirmatory Benchmarked (`M07` & `M09`)** (`fusion_v2`, `fusion_video`) | Image `N=170` (`H1/H2` confirmed, `H3` null preserved) + Video `N=16` (`0.0000` MVR, $p=0.000252$ Holm; `calibrated_video_score: null`) |
| Runtime Capability Scheduler & Browser WASM Core | **Implemented & CI-Gated (`M08`–`M11`)** (`cryptolens-types`, `cryptolens-policy`, `wasm-c2pa-probe`, `web/`) | `FAST` / `BALANCED` / `DEEP_RESEARCH` scheduler + **12-endpoint** WASM core + `macos-build-smoke` CI + **9** libFuzzer harnesses |
| Hardware WebGPU Browser Inference | **Implemented Wrapper; Host Gate `BLOCKED / NOT_VERIFIED`** | Adapter probing + `WARP` / `SwiftShader` anti-spoofing + `device.lost` fallback verified; host Chrome exposed `null` / `WARP` |

> [!IMPORTANT]
> CRYPTOLENS (`v0.3.0-preview`) is an **open-source, research-preview verification product**. It is **not** Chrome Web Store listed, never claims hardware WebGPU speedup on software adapters (`WARP`/`SwiftShader`), excludes binary model weights and GPL codecs from distribution, keeps `calibrated_video_score: null`, and never treats cryptographic validity as proof of real-world event truthfulness (`Rule 6`) or courtroom admissibility (`Rule 19`).

---

## 4. Problem Statement

Modern media verification splits across disconnected approaches that fail independently:

1. **Pure cryptographic provenance (C2PA)** detects byte modification accurately when credentials remain attached, yet metadata stripping removes manifests cleanly (`NO_PROVENANCE != TAMPERED`), historical parent-ingredient failures can be hidden behind valid current signatures, and standard root hashes alone do not localize *which* pixel region changed.
2. **Stand-alone robust watermarking** recovers identifiers after recompression, yet short payloads cannot carry self-contained PKI chains and remain vulnerable to watermark transplantation unless bound cleanly to authenticated spatial or manifest assertions.
3. **Passive computer vision / forensic detectors** localize splices without sidecars, yet trigger domain-shift false positives (`80%` authentic procedural FPR observed on `TruFor` in M07), miss peripheral high-res splices under naive `512px` center-cropping (`0.030–0.039` score), and hoard gigabytes of native OS commit memory (`3.89–5.51 GB` under default ONNX Runtime arenas on `8 GB` laptops).

## 5. Scientific Objectives

- **Preserve epistemic separation:** Represent cryptographically verified facts, signer assertions, PKI trust state, exact pixel commitments, watermark locators, statistical forensic anomalies, and skipped/unsupported checks as strictly typed evidence (`7` classes; skipped stages always record `implies_authenticity = false`).
- **Replace arbitrary score averaging with policy precedence (`Rule 16`):** Reconcile signals via 4-valued Belnap claim states (`SUPPORTED_ONLY`, `OPPOSED_ONLY`, `BOTH_SUPPORTED_AND_OPPOSED`, `NEITHER`), a cycle-bounded corroboration DAG (`<=256` nodes, `<=512` edges, depth `<=32`), and conflict rules `CF-01`–`CF-09` (`VCF-01`, `VCF-02`, `VCF-04`, `VCF-05` for video).
- **Preserve instrumented local-first offline execution (`Rule 11`):** Enforce strict `offline_strict` mode in Rust/Python (`0` outbound requests observed under socket/DNS traps & 40 `c2pa-rs` fixtures) and strict same-origin CSP (`default-src 'self'`, zero CDN scripts) in browser Web Workers.
- **Measure performance & hardware honestly (`Rule 13`):** Separate Python `tracemalloc` from native `Win32 GetProcessMemoryInfo`, keep M08 optimization strictly disjoint from M07 confirmatory clusters, reject bloated/broken quantized models, and block software GPU spoofing.

## 6. Main Capabilities

| Capability | Classification | Implementation Module |
|---|---|---|
| Shared Application API & Draft 2020-12 Schemas | **Implemented (`M10`)** | [`crates/cryptolens-engine`](./crates/cryptolens-engine), [`audit-report.v1.schema.json`](./schemas/audit-report.v1.schema.json), [`evidence-bundle.v1.schema.json`](./schemas/evidence-bundle.v1.schema.json) |
| Dedicated Offline Native CLI (`cryptolens`) | **Implemented (`M10`)** | [`crates/cryptolens-cli`](./crates/cryptolens-cli) (`inspect`, `verify`, `batch`, `capabilities`, `models`, `creator`, `report`, `doctor`) |
| Minimal-Permission Chrome MV3 Extension & Workspace | **Implemented (`M10`)** | [`web/extension/`](./web/extension), [`web/src/audit_adapter.ts`](./web/src/audit_adapter.ts), [`web/src/extension_background.ts`](./web/src/extension_background.ts) |
| Non-Custodial TrustMark Q + C2PA Creator Pipeline | **Implemented (`M10`)** | [`src/cryptolens_ref/product/`](./src/cryptolens_ref/product), [`crates/cryptolens-engine/src/creator.rs`](./crates/cryptolens-engine/src/creator.rs) |
| Bounded JPEG, PNG & Short-Video MP4 Ingestion + Magic/Box Bounds | **Implemented (`M02`, `M09`)** | [`crates/cryptolens-provenance`](./crates/cryptolens-provenance), [`crates/cryptolens-video`](./crates/cryptolens-video) |
| Native `c2pa-rs` Image & Video BMFF Verification + Offline PKI | **Implemented (`M02`, `M09`)** | [`video_c2pa.rs`](./crates/cryptolens-provenance/src/video_c2pa.rs), [`crates/cryptolens-policy`](./crates/cryptolens-policy) |
| Authenticated Spatial Tile & Experimental Temporal Merkle Commitments | **Implemented (`M03`, `M09`)** | [`crates/cryptolens-spatial`](./crates/cryptolens-spatial), [`temporal_commit.rs`](./crates/cryptolens-video/src/temporal_commit.rs) |
| Combined C2PA + Spatial Assertion Signing CLI | **Implemented (`M03`, `M09`)** | [`crates/cryptolens-fixtures`](./crates/cryptolens-fixtures) |
| Capability Descriptor & `FAST`/`BALANCED`/`DEEP_RESEARCH` Scheduler | **Implemented (`M08`)** | [`runtime.rs`](./crates/cryptolens-types/src/runtime.rs), [`scheduler.rs`](./crates/cryptolens-policy/src/scheduler.rs), [`src/cryptolens_ref/runtime/`](./src/cryptolens_ref/runtime) |
| No-GPL Streaming Decoder, Adaptive Sampling & Temporal/Spatial Forensics | **Implemented (`M09`)** | [`src/cryptolens_ref/video/`](./src/cryptolens_ref/video) |
| Production 12-Endpoint Rust-to-WASM Core & Browser WebCodecs Audit Lab | **Implemented (`M08`–`M09`)** | [`experiments/wasm-c2pa-probe/`](./experiments/wasm-c2pa-probe), [`web/`](./web) |
| TrustMark Variant Q ONNX (`+ tensorReuse`) & Classical DCT-QIM Watermarking | **Implemented (external weights)** | [`src/cryptolens_ref/watermark/`](./src/cryptolens_ref/watermark), [`web/src/worker.ts`](./web/src/worker.ts) |
| Arena-Free Tiled Forensics & Zero-Pickle ONNX Backend (`SAFIRE` / `TruFor`) | **Implemented (external weights)** | [`backend.py`](./src/cryptolens_ref/forensics/backend.py), [`src/cryptolens_ref/forensics/classical/`](./src/cryptolens_ref/forensics/classical) |
| Paraconsistent Belnap v2 Fusion & Four-Signal Orchestrator | **Implemented** | [`fusion_v2.py`](./src/cryptolens_ref/fusion_v2.py), [`orchestrator.py`](./src/cryptolens_ref/orchestrator.py) |
| Hardware WebGPU Acceleration | **Probed; Host Gate `BLOCKED / NOT_VERIFIED`** | [`web/src/capabilities.ts`](./web/src/capabilities.ts) |
| Release Reproducible Packager & License Audit | **Implemented (`M10`)** | [`scripts/package_m10_release.py`](./scripts/package_m10_release.py), [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) |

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
    HARD -- "Yes" --> VIOL["Preserve Explicit Violation (`SPATIAL_INTEGRITY_VIOLATION`, `INVALID_PROVENANCE`, `UNTRUSTED_SIGNER`)"]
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

## 11b. Mission 09 (`CHRONOS`) Video Provenance & Spatiotemporal Architecture Diagrams

### 11b.1 Video Diagram 1 — Bounded ISO-BMFF Ingestion & Support Contract
```mermaid
flowchart LR
    MP4["Untrusted MP4 Bytes"] --> SZ{"file_bytes <= max_file_bytes?"}
    SZ -- "No / 0" --> RLE["RESOURCE_LIMIT_EXCEEDED"]
    SZ -- "Yes" --> BOX["Walk ISO-BMFF Boxes (ftyp, moov, trak, mdia, stbl, uuid, moof)"]
    BOX --> SEC{"sinf / encv / moof / multi-trak / non-H264?"}
    SEC -- "Yes" --> UNS["UNSUPPORTED (Fail Closed Before Decode)"]
    SEC -- "No" --> DIM{"Checked Width/Height/Duration Bounds?"}
    DIM -- "Malformed" --> MAL["MALFORMED"]
    DIM -- "Exceeded" --> RLE
    DIM -- "Pass" --> SUP["SUPPORTED + Extracted avcC & Sample Offsets"]
```

### 11b.2 Video Diagram 2 — Video C2PA BMFF Provenance & Experimental Temporal Merkle Proof
```mermaid
flowchart TD
    VMP4["Supported H.264 MP4"] --> C2V["c2pa-rs BMFF Verifier (c2pa.hash.bmff.v3)"]
    C2V --> HB{"bmffHash.match & Signature & Offline PKI?"}
    HB -- "Valid Anchor + Match" --> SV["SUCCESSFULLY_VERIFIED (Still Never Proofs Truth - Rule 6)"]
    HB -- "Broken / Untrusted / No Manifest" --> PV["PARTIALLY_VERIFIED (Absent != Tampered - Rule 7)"]

    RAWF["Uncompressed Archival Frames (PTS, Duration, RGBA8 SHA-256)"] --> TMK["CRYPTOLENS-TEMPORAL-LEAF-V1 Merkle Tree"]
    TMK --> TV["temporal-verify (Detects Order, PTS, Deletion; Lossy-Fragile)"]
```

### 11b.3 Video Diagram 3 — No-GPL Bounded Streaming Decode & Adaptive Sampling (`UNKNOWN_UNSAMPLED`)
```mermaid
flowchart LR
    LOC["Local Path (URI Prefixes Blocked)"] --> PRB["ffprobe (shell=False, timeout) / OpenCV Probe"]
    PRB --> STR{"Sampling Strategy (Budget B)"}
    STR -- "uniform" --> SEL["Uniform Indices"]
    STR -- "keyframe" --> SEL2["BMFF stss Sync Indices"]
    STR -- "scene_aware" --> SEL3["50% Uniform + 50% L1 Histogram Peaks +/- 1"]
    STR -- "dense_bounded" --> SEL4["Contiguous <= B Frames"]
    SEL & SEL2 & SEL3 & SEL4 --> YLD["Stream DecodedFrame (Oriented) -> Explicit .release()"]
    YLD --> GAP["Unchecked Frame Windows -> UNKNOWN_UNSAMPLED"]
```

### 11b.4 Video Diagram 4 — Temporal Forensics, Benign Confounders & Segment IoU

## 11c. Mission 11 (`BASTION`) Security Architecture Diagrams

### 11c.1 Security Diagram 1 — Fail-Closed Evidence Bundle Verification & Policy Signer Gate
```mermaid
flowchart TD
    BND["Evidence Bundle Directory"] --> PARSE["Bounded manifest <= 2 MiB + schema v1 check"]
    PARSE --> MODES{"integrity_mode <-> bundle_signature consistent?"}
    MODES -- "Mismatch / Empty artifacts" --> FAIL["FAIL CLOSED (exit 4)"]
    MODES -- "Consistent" --> CONF["Filesystem Confinement (No symlinks, ADS :, CON/NUL, .., case dupe)"]
    CONF --> MAND{"Both audit_report.json & HTML verified?"}
    MAND -- "Missing / digest mismatch" --> FAIL
    MAND -- "Valid hashes + canonical report_digest" --> POL{"--require-signature / --expected-signer?"}
    POL -- "Unsigned or wrong SPKI" --> FAILPOL["FAILED_POLICY / EXPECTED_SIGNER_MISMATCH (exit 4)"]
    POL -- "Satisfied" --> PASS["Verified Offline Receipt (TrustScope = REPORT_INTEGRITY_ONLY)"]
```

### 11c.2 Security Diagram 2 — Canonical `cryptolens.audit_report.v1.1` 10-State Detector Contract
```mermaid
flowchart LR
    DET["Detector Stage (Watermark / Spatial / Temporal)"] --> RAN{"Actually Executed?"}
    RAN -- "No (Not requested / Skipped natively)" --> UNEX["executed=false -> not_requested / not_executed / unsupported / resource_limited / model_unavailable / execution_failed"]
    RAN -- "Yes (Pixels or Frames Processed)" --> EX["executed=true -> executed_no_detection / executed_detected / authenticated_mismatch / inconclusive"]
    UNEX --> ZERO["NEVER emit ambiguous 'missing' or 0.0 false coverage"]
```

### 11c.3 Security Diagram 3 — Crash-Safe Non-Clobbering Creator Workflow & Key/Cert Match
```mermaid
flowchart TD
    IN["Input Media + PEM Cert/Key"] --> CHK["Check regular non-symlink source & output path unused (incl. hard-links)"]
    CHK --> PEM["Parse Leaf Cert DER + PKCS#8 Key DER + Match P-256 SPKI"]
    PEM -- "Mismatch / Symlink / Exists" --> ABORT["Abort BEFORE Signing (No temp leftovers)"]
    PEM -- "Valid" --> SIGN["Sign Memory Buffer + Self-Verify"]
    SIGN --> TMP["CSPRNG+PID create_new Staging (TempFileGuard RAII)"]
    TMP --> RCP["Commit Receipt Bundle First -> hard_link Noclobber Finalize"]
```

### 11c.4 Security Diagram 4 — Bounded Container & Media Stream Parser Defense
```mermaid
flowchart LR
    UNT["Untrusted File Bytes"] --> MAGIC{"JPEG / PNG / MP4 Magic + Size Cap"}
    MAGIC --> BOX["ISO-BMFF Box Walk + stsz Total <= max_file_bytes + Monotonic stsc"]
    MAGIC --> URI["Python Decoder: Block HTTP/RTSP/FILE/CONCAT + Symlinks + LC_ALL=C ffprobe"]
    BOX & URI --> LIM["Reject Bombs / Truncation / Overflows Before Pixel Allocation"]
```

### 11c.5 Security Diagram 5 — Chrome MV3 Service Worker & Worker Boundary Isolation
```mermaid
flowchart LR
    TAB["Active Webpage Context Menu"] --> SW["Service Worker sanitizeHandoffMessage (Reject svg+xml, >4096 URL, neg tabId)"]
    SW --> ST["storage.session Handoff (Cleared Immediately on Read)"]
    ST --> WRK["Dedicated Web Worker (Asset<=64MiB, PEM<=512KiB, Model<=128MiB)"]
    WRK --> UI["DOM Render purely via textContent + Escaped Export (CSP default-src 'self')"]
```

### 11c.6 Security Diagram 6 — Zero-Pickle SHA-256 Model Governance & Staging
```mermaid
flowchart LR
    LOCK["Pinned models/model-lock.json + 1024-MiB Native Ceiling"] --> SYM{"Symlink / Reparse / Traversal?"}
    SYM -- "Detected" --> REJ["Reject Offline (MODEL_SYMLINK / MODEL_PATH_TRAVERSAL)"]
    SYM -- "Clean" --> HASH["Exact File Size + SHA-256 Digest + No .data Sidecar"]
    HASH -- "Match" --> LOAD["Load ONNX Session (or CSPRNG create_new Local Provisioning)"]
```

### 11c.7 Security Diagram 7 — Supply Chain, Unsuppressed Advisories & Release Provenance
```mermaid
flowchart TD
    DEPS["Cargo.lock (377) + npm (41) + PyPI (16)"] --> SBOM["SPDX 2.3 SBOM (434 pkgs) + SHA256SUMS.txt"]
    DEPS --> AUDIT["cargo deny (OK) + npm audit (0 vuln) + Unsuppressed RustSec"]
    AUDIT --> DISC["Disclose RUSTSEC-2023-0071 (rsa), 2026-0543 (chrono), 2024-0370"]
    SBOM --> REL["dist/bastion-v0.3.0-preview (Zero weights, Zero GPL codecs, Self-audit disclosed)"]
```
```mermaid
flowchart TD
    DF["Sampled Oriented DecodedFrames"] --> DUP["Exact SHA-256 & dHash64 Duplicate Check"]
    DF --> PTS["PTS Cadence Deviation Check"]
    DF --> VIS["Luminance JSD + Noise Ratio + Blockiness + Farneback Flow MAD"]
    DUP & PTS & VIS --> MRG["Bridge Adjacent & Paired Cut Boundaries (<=950ms)"]
    MRG --> SEG["TemporalCandidateSegment + boundary_uncertainty_us + benign_alternatives"]
```

### 11b.5 Video Diagram 5 — Spatiotemporal Frame Localization & Per-Frame Watermark Probe
```mermaid
flowchart LR
    FR["Oriented DecodedFrame"] --> DEF["Default: classical_ela_noise_v1 (ELA + Haar Residual)"]
    FR --> OPT["Opt-In Research Mode: TruFor (RESEARCH-ONLY Gated)"]
    DEF & OPT --> MSK["RLE Binary Mask (No Temporal Smoothing Preserves 2-Frame Splices)"]
    FR --> WM["Optional Per-Frame TrustMark Q Decode -> Detect VCF-04 Cross-Frame Locator Conflicts"]
```

### 11b.6 Video Diagram 6 — Qualitative Video Reconciliation (`VCF-01, VCF-02, VCF-04, VCF-05`)
```mermaid
flowchart TD
    EVID["C2PA BMFF + Sampling Gaps + Temporal Cues + Frame Localization + Watermark"] --> RULES{"Cryptographic Precedence?"}
    RULES -- "Manifest + Broken BMFF" --> BRK["INVALID_PROVENANCE_BMFF_MISMATCH + VCF-02 (Crypto Dominates)"]
    RULES -- "Valid C2PA + Visual Anomaly" --> CNF["VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY + VCF-01"]
    RULES -- "Valid C2PA Clean" --> VCL["VERIFIED_PROVENANCE_CLEAN"]
    RULES -- "No Manifest + Anomaly" --> ABSF["ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY (Benign Alternatives Noted)"]
    RULES -- "No Manifest + Clean" --> ABST["ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE (abstained=true, calibrated_video_score=null)"]
```

### 11b.7 Video Diagram 7 — Browser Worker WebCodecs `VideoDecoder` & Clickable Audit Timeline
```mermaid
sequenceDiagram
    participant UI as Browser UI (main.ts)
    participant W as Dedicated Worker (worker.ts)
    participant WASM as 12-Endpoint Rust/WASM Core
    participant WC as WebCodecs VideoDecoder
    UI->>W: Transfer MP4 ArrayBuffer (Zero Network)
    W->>WASM: inspect_video_bmff_in_wasm + verify_video_c2pa_in_wasm
    W->>WASM: extract_mp4_webcodecs_index_in_wasm (avcC + offsets/PTS)
    alt VideoDecoder.isConfigSupported == true
        W->>WC: Bounded Queue (<=2) Chunk Decode -> OffscreenCanvas -> frame.close()
        WC-->>W: Per-frame Luma Residual Diagnostics + UNKNOWN_UNSAMPLED Intervals
    else Unsupported / Unavailable
        W-->>W: Degrade Safely to UNKNOWN_UNSAMPLED (C2PA & BMFF Preserved)
    end
    W-->>UI: Render Clickable #timelineContainer Seek Chips (Zero innerHTML)
```

### 11b.8 Video Diagram 8 — Video Zero-Egress Offline Privacy & Zero-GPL Boundary
```mermaid
flowchart TB
    subgraph Sandbox["Local-First Zero-Egress & Permissive License Boundary"]
        RUST["Apache-2.0 / MIT Rust BMFF & C2PA (0 unsafe code, 0 external sockets)"]
        PY["MIT Python Reference (FORBIDDEN_URI_PREFIXES, shell=False, socket-silent)"]
        BWR["Zero-CDN Chrome Worker (default-src 'self'; media-src 'self' blob:)"]
    end
    EXT["External Network / Remote URIs / Telemetry"] -. "BLOCKED (Pytest Monkeypatch & Chrome 0 External Requests)" .- Sandbox
    GPL["System GPLv3 FFmpeg/FFprobe (User Host Only)"] -. "Isolated Subprocess Never Bundled (git ls-files gated)" .-> PY
```

---

## 11c. Mission 10 (`PRISM`) Product Integration, MV3 Architecture & UI Previews

### 11c.1 Product Screenshots (Playwright Chromium MV3 E2E Capture)

| MV3 Extension Popup | Audit Workspace — Image Evidence Cards | Audit Workspace — Video Timeline & `score=null` | Non-Custodial Creator Guidance |
|---|---|---|---|
| ![MV3 Popup](./reports/mission-10/screenshots/prism-extension-popup.png) | ![Workspace Image](./reports/mission-10/screenshots/prism-workspace-image.png) | ![Workspace Video](./reports/mission-10/screenshots/prism-workspace-video.png) | ![Workspace Creator](./reports/mission-10/screenshots/prism-workspace-creator.png) |

### 11c.2 PRISM Diagram 1 — Shared Engine API (`cryptolens-engine`) & Product Surfaces
```mermaid
flowchart LR
    CORE["Core Crates (types, spatial, policy, video, provenance)"] --> ENG["cryptolens-engine (#forbid(unsafe_code), CancellationToken, ProgressSink)"]
    ENG --> CLI["cryptolens CLI (inspect, verify, batch, creator, report, models, doctor)"]
    CORE --> WASM["12-Endpoint wasm-c2pa-probe (-Oz)"]
    WASM --> WORK["web/src/worker.ts + audit_adapter.ts"]
    WORK --> MV3["Chromium MV3 Extension (popup.html + workspace.html)"]
    CLI & MV3 & PY["src/cryptolens_ref/product/"] --> SCH["Unified cryptolens.audit_report.v1 (calibrated_video_score = null)"]
```

### 11c.3 PRISM Diagram 2 — Minimal-Permission MV3 Context-Menu Safe Handoff
```mermaid
sequenceDiagram
    participant USER as User Right-Click on Page Image
    participant BG as MV3 Service Worker (extension_background.ts)
    participant STORE as chrome.storage.session
    participant WS as Local Workspace Tab (workspace.html)
    USER->>BG: Trigger contextMenus (activeTab, contextMenus, storage ONLY)
    BG->>BG: sanitizeHandoffMessage() (Reject file:, javascript:, chrome:)
    BG->>STORE: Write HandoffRecord (sourceVerifiedOffline=false, authorizedNetworkFetch=false)
    BG->>WS: Open extension workspace tab (ZERO automatic remote download)
    USER->>WS: Drop local image/MP4 bytes -> Verify offline in dedicated Web Worker
```

### 11c.4 PRISM Diagram 3 — Ordered Creator Signing & TrustMark Q Workflow
```mermaid
flowchart LR
    INP["Original Capture (Untouched)"] --> WM["1. Embed BCH(100,61,5) TrustMark Q ONNX"]
    WM --> PRE["2. Pre-Sign Decode & PSNR/SSIM Gate"]
    PRE --> SIGN["3. cryptolens creator sign (--passphrase-env Zeroizing PKCS#8)"]
    SIGN --> SPAT["4. Optional Spatial Tile Merkle + watermark_declaration Assertion"]
    SPAT --> SELF["5. In-Memory Post-Sign Self-Verify Before Atomic Write"]
    SELF --> OUT["Signed NEW Asset + creator_receipt.json + evidence_bundle.v1"]
```

### 11c.5 PRISM Diagram 4 — Self-Verifiable Redacted Evidence Bundle Export
```mermaid
flowchart TD
    REP["UnifiedAuditReport (Redacted Basename by Default)"] --> CAN["canonical_json_string() -> SHA-256 Digest"]
    HTML["render_html_report() (Zero Script/CDN, escaped)"] --> ART["Bundle Artifact Hashes (media_retained = false)"]
    CAN --> MAN["bundle_manifest.json (cryptolens.evidence_bundle.v1)"]
    ART --> MAN
    OPT["Optional --bundle-key P-256"] -->|"ES256 REPORT_INTEGRITY_ONLY"| MAN
    MAN --> VER["cryptolens report verify-bundle (Fails Closed Exit 4 on 1-Byte Tamper)"]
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
│   ├── cryptolens-video/       # Pure-Rust BMFF parser, WebCodecs index extractor & temporal Merkle commit
│   ├── cryptolens-provenance/  # Bounded JPEG/PNG/MP4 ingestion, c2pa-rs adapter, research signing
│   ├── cryptolens-engine/      # Shared product application API, capabilities, model lock, bundles & creator
│   ├── cryptolens-cli/         # Dedicated user-facing `cryptolens` CLI binary (clap 4.6.10)
│   └── cryptolens-fixtures/    # Internal research CLI oracle (differential, fuzz, experiment harnesses)
├── experiments/
│   ├── wasm-c2pa-probe/        # 12-endpoint -Oz Rust-to-WASM verification crate (image + video)
│   ├── video-fixtures/         # Minimal synthetic/signed/2-hop MP4 test fixtures + public test CA cert
│   ├── mission-07/             # Frozen confirmatory corpus protocols, power analysis & predictions
│   ├── mission-08/             # Dev optimization tolerances, OS memory/latency runners, plots & raw JSONs
│   ├── mission-09/             # Confirmatory video N=16 runners, sealed results, resource matrix & plots
│   └── mission-12/             # ATLAS matched-coverage reanalysis, E1-E4 external evals & E2E perf/privacy
├── research/                   # Final academic manuscript (main.pdf, supplementary-material.pdf), 6 vector/raster figs, CHECKSUMS.sha256
├── web/                  # Strictly same-origin browser verification lab, WebCodecs Worker & Playwright harness
├── src/cryptolens_ref/   # Python reference engine, runtime scheduler, video/, watermarking & tiled forensics
├── schemas/              # 16 Draft 2020-12 JSON Schemas (v1/v1.1 audit reports, video, bundles, evidence)
├── models/               # model-lock.json (ONNX/SafeTensors binaries excluded from Git via .gitignore)
├── datasets/             # Pilot, forensics, M07, M08, M09 & M12 disjoint external manifests (c2pa-rs, CocoGlide, CC0)
├── scripts/              # Corpus builders, M12 external & perf runners, Tectonic figure/table generators & validators
├── tests/                # Python unit, video BMFF/C2PA/forensics, differential, stats & WASM parity suites
├── docs/                 # Architecture ADRs (ADR-004, ADR-005), specifications & methodology docs
└── reports/              # Mission 00–12 audit, benchmark, mutation, peer review & publication reports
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
cargo build --release -p cryptolens-fixtures -p cryptolens-cli

# 2. Provision isolated Python environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-ci.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .

# 3. Build 12-endpoint WebAssembly core & local browser lab (optional; requires wasm-pack + Node.js)
Push-Location experiments/wasm-c2pa-probe
wasm-pack build --target web --release
wasm-pack build --target nodejs --release --out-dir pkg-node
Pop-Location
Push-Location web
npm ci --no-audit --no-fund
npm run typecheck; npm run build:extension; npm run audit:extension
Pop-Location
# Load unpacked Chrome MV3 extension via chrome://extensions -> Load unpacked -> web/extension-dist
# Or stage reproducible preview archive (dist/prism-v0.3.0-preview/)
.\.venv\Scripts\python.exe .\scripts\package_m10_release.py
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

## 17. Product CLI Examples (`cryptolens`) & Research Oracle

```powershell
# Inspect environment capabilities, models, and external codecs
.\target\release\cryptolens capabilities --json
.\target\release\cryptolens doctor --lockfile .\models\model-lock.json --workspace-root . --json

# Verify JPEG/PNG or MP4 with unified redacted audit report, HTML, and bundle export
.\target\release\cryptolens verify .\datasets\pilot\assets\src_00_c2pa_signed.jpg --profile balanced --research-profile --bundle-dir .\out_bundle --json
.\target\release\cryptolens verify .\tampered.jpg --fail-on-integrity-violation --json   # exits 6 on verified crypto/spatial failure
.\target\release\cryptolens report verify-bundle .\out_bundle --json                    # exits 4 on any byte mismatch

# Verify short H.264 MP4 video with explicit CA anchor
.\target\release\cryptolens verify .\experiments\video-fixtures\sample_signed_research_160x120.mp4 --profile balanced --research-profile --anchors .\experiments\video-fixtures\sample_signed_video_public_ca.crt --json

# Explicit directory batching without copying source media
.\target\release\cryptolens batch .\inbox --recursive --max-files 64 --out-dir .\batch_reports --csv .\batch.csv --json

# Local non-custodial creator signing into a NEW file (supports encrypted PKCS#8 via --passphrase-env)
.\target\release\cryptolens creator prepare --input .\capture.png --json
.\target\release\cryptolens creator sign --input .\wm.png --output .\signed_out.png --cert .\chain.pem --key .\enc.pem --passphrase-env CRYPTOLENS_PASS --anchors .\ca.pem --embed-spatial --receipt-dir .\receipt
```

Research fixture harnesses remain isolated under `.\target\release\cryptolens-fixtures` (e.g., `reconcile-v2-json`, `schedule-plan`, `verify-video`).

## 18. Testing Instructions

```powershell
# Full Rust checks & workspace tests (all 8 workspace crates, 250 tests)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p cryptolens-fixtures -p cryptolens-cli

# Full Python, schema, parity, creator & clean-install suite (609 tests under tests/, 613 root-collected)
.\.venv\Scripts\python.exe -m pytest tests -rs -v --cov=cryptolens_ref --cov-branch

# MV3 extension build, minimal-permission/CSP audit, TS security, Chromium E2E & mutation gates
Push-Location web
npm run typecheck; npm run build:extension; npm run audit:extension
node scripts/run_ts_security_tests.mjs
node scripts/run_mv3_extension_e2e.mjs
Pop-Location

.\.venv\Scripts\python.exe .\scripts\validate_skills.py --check
.\.venv\Scripts\python.exe .\scripts\test_skill_activation.py
.\.venv\Scripts\python.exe .\scripts\run_m10_mutation_campaign.py
```

## 18b. Mission 12 & 12.1 (`ATLAS` / `SCRIPTOR`) Scientific Validation, External Benchmarks & Manuscript

- **Post-Hoc Matched-Coverage & Holm–Bonferroni Confirmatory Analysis:** On `N=170` natural source clusters (`1,020` assets), `cryptolens_v2_nexus_abstain` reduces full-cohort MVR (safety-critical false provenance approval / suppressed hard violation) to **`0.0049`** (`5/1,020`, `[0.0010, 0.0098]`, Holm `p < 10^-30`) while observing `0/170` benign covered FP (`0.0000`, CP CI `[0.0000, 0.0215]`, `p = 4.66e-10`), and retains **`0.0042`** (`4/945`) vs `0.1185` (`112/945`) in post-hoc matched-coverage reanalysis of the frozen M07 sealed outputs while preserving **`H3` null** (`0.0402` vs `0.0382`, `p = 1.0`).
- **External Benchmarks (`E1`–`E4`, non-Git raw media):**
  - **`E1` (`c2pa-rs`, `40` fixtures: `25` JPG, `4` PNG, `5` WebP, `6` MP4):** Behavioral offline vector testing under `offline_strict` (not formal C2PA conformance certification): `14 untrusted_signer`, `10 no_cryptographic_provenance`, `4 cryptographic_integrity_failure`, `10` fail-closed `exit=3` WebP/polyglot/unsupported MP4, `2` bounded resource rejections `exit=5`, with `0` outbound requests.
  - **`E2` (`nebula/CocoGlide`, `60` pairs = `120` images; MS-COCO research terms, `TruFor`-author OOD test set):** Classical `ELA+Haar` runs in `18.51 ms` (`AUROC=0.5144`, `Pix-F1=0.0014`, `0.0000` clean FPR); isolated `[RESEARCH-ONLY]` `TruFor` reaches `AUROC=0.7953` (`Pix-F1=0.2844`, calibrated `ECE=0.1229`, `CleanImgFPR=0.0667`, `1195.87 ms`); permissive `SAFIRE` (`15`-pair / `30`-image CPU subset vs originally budgeted `20` pairs / `40` images) reaches `Pix-F1=0.3609` alongside `0.6667` clean-image FPR at `18.51 s/image`.
  - **`E3` (`Wikimedia CC0` Moving Video, `72` clips / `12` sources):** `scene_aware` `B=12` sampling improves Temporal IoU **`0.3107`** vs `0.1488` (`p=0.00684`), catches `10/12` signed splices (`VCF-01`, `2/72 = 0.0278` MVR), preserves `VCF-05` & `calibrated_video_score=null` (`100%`), while natural motion flags advisory anomalies on `11/12` clean clips (`0/36` false cryptographic violations).
  - **`E4` (`TrustMark Q`, `30` embedded × 7 regimes + `30` neg controls):** `0/30` negative-control false positives (`mean PSNR=43.633 dB`), `1.0000` (`30/30`) on clean/resize/blur, `0.9333` (`28/30`) `jpeg_q75`, `0.8333` (`25/30`) `jpeg_q50`, and **`0.0000` (`0/30`) on center `50%` cropping**.
- **Research Paper & Audited Reproducibility Scope:** Compiled [main.pdf](./research/paper/main.pdf) (`10` pp.) & [supplementary-material.pdf](./research/paper/supplementary-material.pdf) (`2` pp.), 6 colorblind-safe Okabe-Ito vector/raster figures under `research/figures/`, `37` live-verified citations (`research/paper/references.bib`), 11-gate author sign-off checklist (`research/paper/author-review-checklist.md`), and isolated sealed-prediction/schema reproduction via `scripts/reproduce_mission12_clean.py` (separate scripts run builds, tests, and external detectors `E1`–`E4`).
- **Mission 13 (`CONSILIUM`) Human Academic Review Handoff (`HUMAN_AUTHOR_APPROVAL_REQUIRED`):** Portable local review package (`102` files + `SHA256SUMS.txt` in gitignored `dist/consilium-v0.3.0-preview-review-package/` & `.zip`), 10-gate author confirmation form ([`author-confirmation-gate.md`](./reports/mission-13/author-confirmation-gate.md)), and verified venue shortlist ([`venue-suitability-assessment.md`](./reports/mission-13/venue-suitability-assessment.md)) prepared without external submission.
- **Non-Claims & Explicit Limitations Preserved:** Hardware Chromium WebGPU acceleration remains **`BLOCKED / NOT_VERIFIED`**, `RUSTSEC-2023-0071`/`2026-0543`/`2024-0370` remain unsuppressed upstream `c2pa 0.92.5` transitive dependencies, no `<47.7 MiB` (`50 MB`) permissive pixel localizer exists off-the-shelf (`M12-T18`), and no external third-party security audit has been performed (`Research-Preview Prototype`).

---

## 19. Verified Experimental Results (`Mission 00` – `Mission 11: BASTION`)

### 19.a Mission 11 (`BASTION v0.3.0-preview`) Security Hardening, Assurance & Verification Summary

| Assurance Axis | Measured Outcome | Verification Suite / Evidence | Status |
|---|---|---|---|
| **Automated Test Baseline (`859` tests)** | **`250` Rust tests + `609` Python tests** (`89%` combined branch coverage across `5,063` stmts / `1,802` branches) + `5` TS checks + `71/71` skills | `cargo test --workspace`, `pytest tests --cov --cov-branch`, `run_ts_security_tests.mjs` | **Verified** |
| **Security Mutation Campaign (`M11-T28`)** | **`12 / 12` (`100.0%`) M11 security mutants KILLED** | `scripts/run_m11_mutation_campaign.py` (`reports/mission-11/bastion-mutation-results.json`) | **Verified** |
| **MV3 Extension Package & Footprint (`M11-T25`)** | Unpacked pruned **`101,417,516 B -> 50,810,238 B` (`-49.90%`)** across `22` audited files; ZIP **`13,438,808 B` (`-48.63%`)** | `npm --prefix web run audit:extension`, Chromium `158` MV3 E2E (`0` net requests) | **Verified** |
| **Fuzzing, Properties & Differential (`M11-T26`–`T29`)** | **`9`** libFuzzer targets checked (`+3` new: bundle, temporal, model lock); `5` Rust proptests + `4` Python Hypothesis tests; **`6/6`** differential CLI/Py matches | `cargo check --manifest-path fuzz/Cargo.toml`, `bastion_properties`, `differential-verification-results.json` | **Verified** |
| **OS Memory Endurance (`M11-T30`)** | `40` images (`30.19 ms` med) + `10` videos (`175.67 ms` med) + `15` CLI bundles: **`+0.84 MiB`** Win32 `WorkingSetSize` delta; `0` leftover temp files | `Win32 kernel32.K32GetProcessMemoryInfo` (`endurance-testing-results.json`) | **Verified** |
| **SPDX SBOM & Release Provenance (`M11-T33`–`T34`)** | **`434`-package SPDX 2.3 SBOM** (`377` Cargo + `41` npm + `16` PyPI); `npm audit` `0` vulns; Cargo `3` unsuppressed advisories | `scripts/package_m11_release.py` (`reports/mission-11/sbom-spdx-2.3.json`) | **Verified** |

### 19.b Mission 10 (`PRISM v0.3.0-preview`) Product Performance & Creator Pipeline Summary

| Subsystem / Metric | Measured Result (`Win32 Release`) | Bound / Companion Check | Verification Verdict |
|---|---|---|---|
| **Native CLI (`cryptolens.exe`, `16.93 MB`)** | `--help`: `18.67 ms` (`5.18 MB` Peak WS); Signed JPG (`balanced`): `14.49 ms` (`9.36 MB`); Signed MP4 (`balanced`): `17.08 ms` (`9.72 MB`) | `5`-image batch: `36.44 ms` (`9.34 MB` RSS); `cryptolens doctor`: offline models + zero bundled GPL | **Verified (`M10-T33`, `M10-T35` 8-step isolated prefix)** |
| **MV3 Extension Package (`web/extension-dist/`)** | `37` files audited (`96.72 MB` unpacked w/ vendored ORT+WASM; **`26,160,195 B` zipped**, `6,008.9 KB` `.wasm`) | Permissions strict `["activeTab","contextMenus","storage"]`; `0` CDNs, `0` `innerHTML`, `0` external Chrome requests | **Verified (`audit:extension`, Chromium E2E)** |
| **Ordered Creator Workflow (`TrustMark Q` + C2PA + Spatial)** | `1,241.52 ms` total (`135.0 ms` encode); **`44.643 dB` PSNR**, **`0.991789` SSIM**, `0.0` pre/post-sign BER | Survives `jpeg_q75`, `jpeg_q50`, `resize_75pct`, `png_to_jpeg_reencode`, `metadata_strip_png` (`0.0` BER); **`crop_center_50pct`: not recovered**; CF-07 conflict demonstrated | **Verified (`M10-T28`, `creator_watermark_validation.json`)** |
| **PRISM Automated, Cross-Surface & Security Gates** | **`843` automated tests (`239` Rust + `604` Python, `89%` branch cov)** + `5` TS checks + `11/11` (`100%`) M10 mutants KILLED | All `15` Draft 2020-12 schemas valid; `cryptolens.evidence_bundle.v1` catches 1-byte same-length tamper | **Verified (`M10-T37`; HW WebGPU remains `BLOCKED`)** |

### 19.0 Mission 09 (`CHRONOS`) Confirmatory Video Benchmark & Resource Matrix ($N = 16$ Disjoint Source Clusters, `192` Clips)

| Experiment / Metric | Measured Result (`scene_aware B=12`) | Comparator / Context | Statistical / Security Verdict |
|---|---|---|---|
| **RQ1: Cluster-Mean Major Violation Rate ($\downarrow$)** | **`0.00000`** `[0.0000, 0.0000]` | `Missing=Fake`: `0.41667`; `C2PA BlindTrust`: `0.08333` | **Holm $p = 0.000252$** (`16/16` `VCF-01` caught) |
| **RQ2: Bounded 12-Frame Temporal IoU ($\uparrow$)** | **`0.36652`** `[0.3060, 0.4271]` | `uniform`: `0.27092`; `keyframe`: `0.27010` | **Holm $p = 0.012728$** / $0.015069$ (`0.8482` vs `0.7411` recall) |
| **RQ3: Benign Confounders (`static_hold` / `fade` / `CRF28`)** | `0.0000` MVR; review rate **`0.9375` / `0.4375` / `0.3750`** (`clean_signed` `0.3125` `VCF-01`) | Preserved verbatim (`Rule 13`, zero post-hoc tuning) | `calibrated_video_score = null` across **`576/576`** runs |
| **RQ4: Resolution × Duration Latency & OS Peak RAM (`30s`, `12` frames)** | `480p`: **`3,428 ms` (`137.8 MiB`)**; `720p`: **`6,493 ms` (`211.0 MiB`)**; `1080p`: **`16,048 ms` (`366.5 MiB`)** | `Win32 GetProcessMemoryInfo`; cancel latency **`108.95 ms`** (`1080p 30s`) | Memory bounded `< 370 MiB` (`+6.5` to `+28.5 MiB` `5s→30s`) |
| **TrustMark Q H.264 Video Compression Survival (`256×256`)** | **`0.0000` BER (`3/3` exact locator matches)** at CRF `18, 23, 28, 35` | Mean logit margin `8.37 → 8.09 → 6.95` | Survives H.264 quantization; still requires signed manifest |
| **Headless Chrome `158` Video Worker & M09 Mutation Gate** | `0.48 ms` BMFF + `9.94 ms` C2PA + `5.96 ms` `6`-frame WebCodecs; **`12/12` (`100%`)** M09 mutants killed | `0` external Chrome requests; `0` XSS; exact Node WASM parity | Verified end-to-end; `<50 MB` permissive passive localizer absent (`M09-T15`) |

| RQ1 Major Violation Rate | RQ2 Sampling Temporal IoU | RQ4 Latency, OS Peak RAM & CRF Survival |
|---|---|---|
| ![RQ1 MVR](./experiments/mission-09/plots/rq1_major_violation_comparison.png) | ![RQ2 tIoU](./experiments/mission-09/plots/rq2_sampling_tiou_and_recall.png) | ![RQ4 Resource](./experiments/mission-09/plots/rq4_resolution_latency_ram.png) |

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
| `calibrated_crypto_gated_v2` *(Fairness-hardened)* | `0.1108` `[0.0990, 0.1225]` | `0.9441` | `0.1755` `[0.1553, 0.1951]` | `0.0000` | `0.0000` | **`H1b` Confirmed** (Holm $p < 10^{-30}$) |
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

- **Missions 00–11 (`[VERIFIED]` except HW WebGPU `[BLOCKED]`, upstream RustSec, & external audit):** Research foundation, C2PA + PKI, spatial Merkle proofs, TrustMark Q watermarking, passive forensics, GitHub CI/Security publication, Belnap v2 fusion, `N=190` image & `N=16` video benchmarks, capability scheduler, `-Oz` 12-endpoint WASM core, `macos-build-smoke` CI, `v1.1` honest detector schema, fail-closed bundle/creator/parser/extension security hardening (`BASTION`, `859` automated tests + `12/12` M11 mutants killed + `-49.90%` MV3 footprint), and SPDX 2.3 SBOM complete.
- **Mission 12+ (`[PROPOSAL]`):** Upstream `c2pa-rs` / `rsa` `RUSTSEC-2023-0071` migration, OS keychain / hidden stdin creator passphrase support, discrete hardware WebGPU shader validation, compact `<50 MB` permissive neural localization, and external independent third-party audit ([`mission-12-brief.md`](./reports/mission-11/mission-12-brief.md)).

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
