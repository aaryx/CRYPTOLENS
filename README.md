# CRYPTOLENS

> **Verify Provenance. Localize Tampering. Preserve Trust.**  
> *Never assume authenticity. Establish evidence, verify integrity and communicate uncertainty.*

**Research Lead:** Aaryan Singh · **Repository:** [`aaryx/CRYPTOLENS`](https://github.com/aaryx/CRYPTOLENS) · **License:** [Apache-2.0](./LICENSE) (see [NOTICE](./NOTICE) for dual-licensed `MIT OR Apache-2.0` Rust crates, `CC-BY-SA-4.0` upstream skills, and excluded model weights)

---

## 1. Project Title

**CRYPTOLENS**: *A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision*

## 2. Project Tagline

**Verify Provenance. Localize Tampering. Preserve Trust.**

## 3. Research Status

| Track | Current Status (`Mission 00` – `Mission 06: NEXUS`) | Public Distribution Note |
|---|---|---|
| C2PA Provenance & Offline PKI Trust | **Implemented** (`cryptolens-provenance`, `cryptolens-policy`) | Bounded JPEG/PNG ingestion + `c2pa-rs 0.92.5` + explicit trust anchors |
| Authenticated Spatial Integrity | **Implemented** (`cryptolens-spatial`) | SHA-256 domain-separated tile Merkle trees + full/selective proofs |
| Robust Watermark Recovery & Offline Registry | **Implemented** (`cryptolens_ref.watermark`) | BCH(100,61,5) locator + offline registry + external `TrustMark Q` ONNX |
| Passive Forensic Localization | **Implemented (Dev/Pilot)** (`cryptolens_ref.forensics`) | Classical suite + external `SAFIRE` (permissive) / `TruFor` (nonprofit-only) ONNX + LOO-CV `logit_temperature` calibration |
| Paraconsistent Hybrid Evidence Fusion & Orchestrator | **Implemented (`NEXUS v2`)** (`fusion_v2`, `dependency_graph`, `orchestrator`) | Belnap 4-valued claim states, cycle-safe dependency DAG (`MAX_GRAPH_NODES=256`), asymmetric abstention, Python/Rust v2 parity |
| Browser Inference / Chrome MV3 Extension | **Experimental / Planned** | Headless Chromium WASM C2PA/Spatial verified; hardware WebGPU `[UNVERIFIED]`; MV3 extension planned |
| Video Temporal Forensics & Powered H1–H3 Study | **Protocol Frozen for Mission 07** | Confirmatory `N >= 150`-source protocol pre-registered (`research/methodology/mission-07-frozen-evaluation-protocol.md`) |

> [!IMPORTANT]
> CRYPTOLENS is a **research-first engine**. It does **not** ship a stable production CLI release, hosted verification API, or Chrome extension yet, and never claims cryptographic certainty of real-world event truthfulness (`Rule 6`) or courtroom admissibility (`Rule 19`).

---

## 4. Problem Statement

Modern media verification splits across disconnected approaches that fail independently:

1. **Pure cryptographic provenance (C2PA)** detects byte modification accurately when credentials remain attached, yet metadata stripping removes manifests cleanly (`NO_PROVENANCE != TAMPERED`), historical parent-ingredient failures can be hidden behind valid current signatures, and standard root hashes alone do not localize *which* pixel region changed.
2. **Stand-alone robust watermarking** recovers identifiers after recompression, yet short payloads cannot carry self-contained PKI chains and remain vulnerable to watermark transplantation unless bound cleanly to authenticated spatial or manifest assertions.
3. **Passive computer vision / forensic detectors** localize splices and copy-move edits without sidecars, yet trigger benign-edit false positives (`16.7%–41.7%` Benign-Edit FPR observed in pilot evaluation), degrade under smoothing/blur, and conflate probabilistic suspicion with proof when naively averaged alongside cryptographic signals.

## 5. Scientific Objectives

- **Preserve epistemic separation:** Represent cryptographically verified facts, signer assertions, PKI trust state, exact pixel commitments, watermark locators, statistical forensic anomalies, and unsupported/unavailable checks as strictly typed evidence classes (`7` classes).
- **Eliminate arbitrary score averaging (`Rule 16`):** Reconcile signals using conflict-preserving multi-axis rules rather than collapsing `valid signature + high TruFor anomaly` into a single meaningless percentage.
- **Maintain local-first zero-egress privacy (`Rule 11`):** Verify media offline by default without leaking media hashes, remote C2PA manifest URLs, OCSP queries, or unpublished imagery over the network.
- **Measure cross-signal behavior adversarially:** Evaluate benign recompression, cropping, geometric warps, metadata stripping, transplantation, and cross-runtime numerical parity under source-disjoint splits.

## 6. Main Capabilities

| Capability | Classification | Implementation Module |
|---|---|---|
| Bounded JPEG/PNG Ingestion & Magic-Byte Validation | **Implemented** | [`crates/cryptolens-provenance`](./crates/cryptolens-provenance) |
| Native `c2pa-rs` Verification & Offline PKI Trust Engine | **Implemented** | [`crates/cryptolens-provenance`](./crates/cryptolens-provenance), [`crates/cryptolens-policy`](./crates/cryptolens-policy) |
| Authenticated Spatial Tile Merkle Commitments & Proofs | **Implemented** | [`crates/cryptolens-spatial`](./crates/cryptolens-spatial), [`spatial.py`](./src/cryptolens_ref/spatial.py) |
| Combined C2PA + Spatial Assertion Research Signing CLI | **Implemented** | [`crates/cryptolens-fixtures`](./crates/cryptolens-fixtures) |
| TrustMark Variant Q ONNX + Classical DCT-QIM Watermarking | **Implemented (external weights)** | [`src/cryptolens_ref/watermark/`](./src/cryptolens_ref/watermark) |
| Signed Soft-Binding Offline Provenance Registry (`SEC-M05-01`) | **Implemented** | [`registry.py`](./src/cryptolens_ref/watermark/registry.py) |
| Classical Forensics (ELA, Noise, JPEG BAG, Frequency, ORB Copy-Move) | **Implemented** | [`src/cryptolens_ref/forensics/classical/`](./src/cryptolens_ref/forensics/classical) |
| Zero-Pickle Learned Localization ONNX Backend (`SAFIRE` / `TruFor`) | **Implemented (external weights)** | [`src/cryptolens_ref/forensics/backend.py`](./src/cryptolens_ref/forensics/backend.py) |
| Four-Signal Reconciliation & Cross-Runtime Parity Oracle | **Implemented** | [`reconciliation.py`](./src/cryptolens_ref/reconciliation.py), [`reconcile.rs`](./crates/cryptolens-policy/src/reconcile.rs) |
| WebAssembly C2PA/Spatial Probe | **Experimental** | [`experiments/wasm-c2pa-probe/`](./experiments/wasm-c2pa-probe) |
| Chrome MV3 UI, Hardware WebGPU & Video BMFF Pipeline | **Planned** | Deferred beyond `Mission 06` |

---

## 7. System Architecture

CRYPTOLENS separates untrusted media parsing, four heterogeneous signal pipelines, SHA-256-locked local inference backends, and deterministic policy reconciliation:

```mermaid
flowchart LR
    M["Untrusted Media (JPEG / PNG)"] --> ING["Bounded Ingestion & Canonicalization"]
    ING --> C2PA["Signal 1: C2PA + Offline PKI (crates/cryptolens-provenance, policy)"]
    ING --> SPATIAL["Signal 2: Spatial Tile Merkle Verifier (crates/cryptolens-spatial)"]
    ING --> WM["Signal 3: Watermark Decoder & Signed Registry (TrustMark Q / DCT-QIM)"]
    ING --> PASSIVE["Signal 4: Passive Forensics (Classical + SAFIRE / TruFor ONNX)"]

    C2PA --> NORM["Typed Evidence Normalization (7 Epistemic Classes)"]
    SPATIAL --> NORM
    WM --> NORM
    PASSIVE --> NORM

    NORM --> REC["Deterministic Four-Signal Reconciliation (CF-01..CF-09 + Parity Oracle)"]
    REC --> REP["Draft 2020-12 Uncertainty-Preserving Verification Report"]
```

## 8. End-to-End Verification Flow

### 8.1 Media Verification Lifecycle

```mermaid
sequenceDiagram
    participant U as Analyst (Local Device)
    participant I as Bounded Ingestion
    participant S as Four Signal Extractors
    participant R as Reconciliation Engine
    U->>I: Supply candidate bytes + offline policy
    I->>I: Check magic bytes, bounds, SHA-256 digest
    I->>S: Dispatch immutable asset digest & canonical buffers
    Note over S: Zero outbound HTTP/OCSP/AIA calls (strict_offline)
    S-->>R: Emit typed EvidenceRecord[] (with calibration & limitations)
    R->>R: Evaluate provenance, signer trust, integrity, conflicts
    R-->>U: Multi-axis report + spatial overlay (never bare "% authentic")
```

### 8.2 C2PA & Offline PKI Trust-Validation Process

```mermaid
flowchart TD
    B["Candidate JPEG / PNG Bytes"] --> J{"JUMBF / C2PA Present?"}
    J -- "No" --> NP["PROVENANCE: NO_PROVENANCE (Not Proof of Manipulation)"]
    J -- "Malformed / Overflow" --> OP["OPERATIONAL_FAILURE / UNSUPPORTED"]
    J -- "Yes" --> SIG["Verify COSE Claim Signature & Hard Binding"]
    SIG --> ING["Inspect Bounded Parent Ingredient Graph"]
    SIG --> PKI{"Matches Explicit Local Trust Anchor & Epoch?"}
    PKI -- "Valid Crypto, Untrusted Key" --> UT["VERIFIED_CRYPTOGRAPHICALLY + UNTRUSTED_SIGNER"]
    PKI -- "Trusted Key + Offline OCSP/TSA Check" --> VT["TRUSTED_AT_OFFLINE_POLICY + REVOCATION_UNKNOWN_OFFLINE"]
    ING -- "Parent Failed" --> HIST["Preserve Historical Failure Separately"]
```

## 9. Creator Signing & Provenance Recovery Flows

### 9.1 Authenticated Spatial Reference Verification

```mermaid
flowchart TD
    CAND["Candidate Image -> Canonical RGB/RGBA Grid"] --> MODE{"Reference Material Provided?"}
    MODE -- "None" --> SU["SPATIAL: UNAVAILABLE"]
    MODE -- "Root Commitment Only" --> RO["Compare Global Root -> Verified Match OR Root Mismatch (Cannot Localize)"]
    MODE -- "Full Leaves or Selective Merkle Proofs" --> INC["Verify Leaf Coords, Dimensions & Domain-Separated SHA-256 Path Against Signed Root"]
    INC -- "Inclusion Valid + Bytes Match" --> INT["Region Verified Intact"]
    INC -- "Inclusion Valid + Bytes Differ" --> MOD["PROVEN_REGION_MODIFICATION (Per-Tile Localization)"]
    INC -- "Path / Index / Root Invalid" --> INV["INVALID_PROOF_MATERIAL (Reject Collages/Replays)"]
```

### 9.2 Watermark-Assisted Offline Provenance Recovery

```mermaid
flowchart LR
    IMG["Stripped Candidate Media"] --> DEC["TrustMark Q / DCT Decoder (SHA-256 Locked)"]
    DEC -->|"Logit Margin >= Frozen Threshold & BCH_5 OK"| LOC["61-bit Locator (Version + Namespace + 48-bit ID)"]
    DEC -->|"Margin < Threshold or ECC Fail"| MISS["WATERMARK_ABSENT (Never Proves Stripping)"]
    LOC --> REG["Local Provenance Registry (CWE-22 Safe)"]
    REG --> C2["Verify Active Manifest & Signed c2pa.soft-binding Match"]
    C2 -->|"Locator Matches Signed Binding"| REC["RECOVERED_UNBOUND_OR_BOUND_PROVENANCE + Explicit Asset-Match Check"]
    C2 -->|"Locator Mismatch (SEC-M05-01)"| FAIL["REGISTRY_INTEGRITY_FAILED"]
```

### 9.3 Combined Creator Signing Workflow

```mermaid
flowchart LR
    SRC["Creator Original Image"] --> CANON["Canonicalize & Build Tile Merkle Tree (Root + Metadata)"]
    SRC --> WM["Embed Random Locator Watermark (Optional, Explicit Opt-In)"]
    CANON --> ASSERT["Attach cryptolens.spatial.commitment.v1 Assertion"]
    WM --> SB["Attach Signed c2pa.soft-binding Assertion"]
    ASSERT --> SIGN["Sign C2PA Manifest (ES256 Test/User Key)"]
    SB --> SIGN
    SIGN --> OUT["Signed Media + Offline Registry Record + Archival Reference"]
```

## 10. Evidence Reconciliation Flow

CRYPTOLENS preserves visible conflicts instead of muting one signal with another:

```mermaid
flowchart TD
    REC["EvidenceRecord[]"] --> P["Axis: Provenance Status"]
    REC --> T["Axis: Signer Trust"]
    REC --> C["Axis: Content / Spatial Integrity"]
    REC --> W["Axis: Watermark Recovery"]
    REC --> F["Axis: Passive Forensic Suspicion"]
    REC --> CF{"Conflict Engine (CF-01..CF-09)"}
    CF -->|"CF-01..06"| C1["C2PA Valid vs Asset Modified / Spatial Contradictions"]
    CF -->|"CF-07"| C2["Recovered Watermark vs Modified Spatial Proof (Transplant)"]
    CF -->|"CF-08"| C3["Spatially Intact Reference vs Elevated Passive Anomaly"]
    CF -->|"CF-09"| C4["Recovered Locator Binding Mismatch vs Clean Passive"]
    P & T & C & W & F & C1 & C2 & C3 & C4 --> SUM["Multi-Axis Summary + Explicit Limitations"]
```

## 11. Local-First Privacy Model

```mermaid
flowchart TB
    subgraph Device["Local Execution Boundary (Zero Default Network Egress)"]
        direction TB
        CLI["Rust CLI / Python Reference / Local ONNX Runtime"]
        LOCK["SHA-256 Pinned Local Store (models/model-lock.json + Local Registry)"]
        MEM["Bounded Buffers & Non-Reidentifiable Report Paths"]
        CLI <--> LOCK
        CLI --> MEM
    end
    NET["Remote Internet / OCSP / AIA / Cloud Manifest URIs / Telemetry"]
    Device -. "BLOCKED under strict_offline (Zero Sockets / HTTP)" .- NET
```

---

## 12. Technology Stack

- **Core Systems & Cryptography (Rust 2021, `1.100.1`):** `c2pa = 0.92.5` (`rust_native_crypto`), `sha2`, `hex`, `image = 0.25.10` (`png`, `jpeg`), `serde`, `thiserror`, `proptest`. Enforced `#![forbid(unsafe_code)]` and `clippy::{unwrap_used,expect_used,panic} = "deny"`.
- **Reference Engine & Inference (Python `3.14.3`):** `jsonschema`, `c2pa-python`, `cryptography`, `onnx` / `onnxruntime` (CPU execution, Opset 17 self-contained graphs), `numpy`, `scipy`, `scikit-learn`, `scikit-image`, `opencv-python-headless`, `pillow`, `pytest`, `hypothesis`.
- **Supply Chain & Governance:** `cargo-audit`, `cargo-deny`, `wasm-pack`, 71 SHA-256-locked skills in `skills.lock.json`, and Draft 2020-12 JSON Schemas in `schemas/`.

## 13. Repository Structure

```text
CRYPTOLENS/
├── .agents/skills/       # 71 commit-pinned local skills (51 upstream + 20 custom cryptolens-*)
├── .github/              # Pinned CI, security, fuzzing, and reproducibility workflows
├── crates/
│   ├── cryptolens-types/       # Core evidence records, policy config, canonical JSON, errors
│   ├── cryptolens-policy/      # Offline PKI trust policy and conflict-aware reconciliation
│   ├── cryptolens-spatial/     # Canonical image profile & domain-separated tile Merkle engine
│   ├── cryptolens-provenance/  # Bounded JPEG/PNG ingestion, c2pa-rs adapter, research signing
│   └── cryptolens-fixtures/    # CLI oracle & cross-language parity/benchmark runner
├── src/cryptolens_ref/   # Python reference oracle, watermarking & passive forensics subsystems
├── schemas/              # Versioned Draft 2020-12 JSON Schemas (evidence, report, policy, forensics)
├── models/               # model-lock.json (ONNX binaries excluded from Git via .gitignore)
├── scripts/              # Explicit model acquisition (--verify-only), skill & mutation validators
├── datasets/             # Bounded pilot (48) & forensics dev/calibration (100) SHA-256 manifests
├── experiments/          # Reproducible C2PA, spatial, watermark, forensics & canary experiments
├── fuzz/                 # 5 Linux libFuzzer harnesses (ingestion, c2pa, reconcile, spatial)
├── tests/                # Python unit, property-based, schema, privacy & Rust differential tests
├── docs/                 # Architecture ADRs, specifications, threat models & dataset cards
├── research/             # Verified BibTeX, literature reviews, novelty matrices & protocols
└── reports/              # Mission 00–05 verification, security & publication audit reports
```

---

## 14. Installation and Environment Setup

### Prerequisites
- **Rust:** `rustup` + stable toolchain (`1.100.1+` tested) with `rustfmt`, `clippy`, and `wasm32-unknown-unknown` target (for WASM probe).
- **Python:** Python `>= 3.11` (`3.14.3` tested) in an isolated virtual environment (`.venv`).

### Setup Commands

```powershell
# 1. Clone repository & enter workspace
git clone https://github.com/aaryx/CRYPTOLENS.git
cd CRYPTOLENS

# 2. Verify and test Rust workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p cryptolens-fixtures

# 3. Provision isolated Python environment (model-independent suite)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-ci.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

## 15. Model Acquisition Instructions

Binary weights (`*.onnx`, `*.safetensors`, `*.pt`, `*.pth`) are **not tracked in Git** to enforce `CWE-502` zero-pickle isolation and separate permissive/research licenses (`Rule 14`). All expected digests are pinned in [`models/model-lock.json`](./models/model-lock.json):

```powershell
# Watermarking (MIT: Adobe TrustMark Variant Q ONNX)
.\.venv\Scripts\python.exe .\scripts\acquire_watermark_models.py --acquire
.\.venv\Scripts\python.exe .\scripts\acquire_watermark_models.py --verify-only

# Passive Forensics (Zero-pickle SafeTensors -> Opset 17 ONNX in isolated .conv_venv)
#   - SAFIRE (Apache-2.0 code / CC-BY-4.0 weights): PERMISSIVE_OPTIONAL_PLUGIN
#   - TruFor (GRIP-UNINA Nonprofit Research Only): RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE
.\.venv\Scripts\python.exe .\scripts\acquire_forensic_models.py --verify-only
```

## 16. Reproducible Quick-Start Examples

### Python Reference Engine (Offline Classical Forensics + Reconciliation)

```python
from pathlib import Path
from cryptolens_ref.forensics.classical import ElaAnalyzer
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.forensics.reporting import build_localization_report, localization_to_evidence_record

canon = canonicalize_for_forensics(Path("datasets/forensics/assets/fsrc_00_astronaut_splice_q60.png").read_bytes())
classical_map = ElaAnalyzer().analyze(canon)
print(classical_map["summary"], classical_map["limitations"])
```

## 17. CLI Examples (`cryptolens-fixtures`)

Built via `cargo build --release -p cryptolens-fixtures` (`target/release/cryptolens-fixtures`):

```powershell
# Verify C2PA provenance strictly offline with explicit research CA anchor
.\target\release\cryptolens-fixtures verify `
  --input .\experiments\c2pa-adversarial\fixtures\03_signed_trusted_research.jpg `
  --anchors .\experiments\c2pa-adversarial\anchors\research_ca_public.crt `
  --research-profile

# Generate deterministic tile Merkle commitment JSON
.\target\release\cryptolens-fixtures spatial-commit `
  --input .\experiments\spatial-signing\fixtures\01_original.png `
  --ref-id ref-001 --tile-w 64 --tile-h 64 --out .\commitment.json

# Verify candidate against full or selective spatial Merkle proof
.\target\release\cryptolens-fixtures spatial-verify `
  --input .\experiments\spatial-signing\fixtures\02_tampered_top_left.png `
  --proof .\proof_bundle.json

# Reconcile typed JSON EvidenceRecord[] via Rust policy engine
.\target\release\cryptolens-fixtures reconcile-json `
  --input .\records.json --policy .\policy.json
```

## 18. Testing Instructions

```powershell
# Full Rust workspace checks (216 Rust tests across 5 crates)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build release CLI before running Python differential tests
cargo build --release -p cryptolens-fixtures

# Full Python + differential test suite (506 tests locally; external ONNX tests report SKIP if weights absent)
.\.venv\Scripts\python.exe -m pytest tests -rs -v --cov=cryptolens_ref --cov-branch

# Verify 71 project skills & routing rules (read-only CI check)
.\.venv\Scripts\python.exe .\scripts\validate_skills.py --check
.\.venv\Scripts\python.exe .\scripts\test_skill_activation.py
```

---

## 19. Verified Experimental Results (Missions 00–06)

| Milestone | Scope Verified (`[VERIFIED]`) | Key Measured Outcomes |
|---|---|---|
| **M01–M02 (`AXIOMA`)** | C2PA + Offline PKI + Rust Parity | `207` tests; `42` adversarial C2PA variants; `1,000` seeded parser mutations; `30/30` Rust mutants killed; `0` outbound sockets in native canary; `4/4` WASM/native parity |
| **M03 (`SPATIUM`)** | Spatial Merkle Commitments + `c2pa-rs` Binding | `329` tests; `44` spatial adversarial fixtures; `32/32` spatial mutants killed; `5,000` deterministic mutations; `2048x1536` memory/latency benchmarked |
| **M04 (`SIGNUM`)** | Watermarking (`TrustMark Q` ONNX + DCT-QIM + Registry) | `460` tests; TrustMark survived `47/54` robustness conditions vs `19/54` DCT-QIM; `14/14` differential watermark parity; `16/16` spatial mismatch detection under watermark transplantation |
| **M05 (`SPECTRA`)** | Passive Forensics (Classical + `SAFIRE` + `TruFor` ONNX) | `583` tests (`374` Py `93%` branch cov + `209` Rust); `54/54` parity tests; `32/32` M05 mutants killed (`100%`); `0` HTTP/socket egress across `8/8` offline stages |
| **M06 (`NEXUS`)** | Formal Belnap v2 Fusion, Orchestrator, Casebook & GitHub CI | **`722` tests** (`506` Py `92%` branch cov + `216` Rust); **`71/71` Python/Rust v2 parity tests**; **`576` exhaustive invariants**; **`32/32` M06 mutants killed (`100%`)**; **`0.0000` MVR** & **`1.0000` conflict detection** vs `0.1970` (`v1`) / `0.2879` (`c2pa_only`) across `66` adversarial scenarios (`63` clusters) |

### Hybrid Fusion Pilot & Calibration Remediation (`M06`, `66` Scenarios / `63` Clusters & `LOO-Cluster-CV`)

- **Hybrid Ablation Benchmark (`cryptolens_v2_nexus_abstain`):** Major Violation Rate **`0.0000`** (`95%` cluster CI `[0.00, 0.00]`), Selective Risk **`0.0385`** (`78.8%` coverage, `0.0000` FPR, `1.0000` conflict detection, `1.0000` verified-fact preservation); ablating C2PA (`0.2121` MVR), Spatial (`0.1667` MVR), Watermark (`0.1061` MVR), or Conflict Rules (`0.2121` MVR) degrades safety substantially.
- **Unified Local E2E Orchestrator (`256x256` PNG, Ryzen 5 5600H CPU):** `classical_fast` (`94.02 ms`, `3.133 MB` traced peak Python memory); `safire_cpu` (`19,957.39 ms`, `220.133 MB` traced peak).
- **LOO-Cluster-CV Calibration (`k=6`, `n=48`):** `logit_temperature` (`0.1952` Brier, `0.1126` ECE) and `reliability_shrunk_platt` (`0.0816` CV ECE -> `0.1332` `pilot_eval` ECE) beat uncalibrated (`0.1797 -> 0.2323` ECE). Synthetic procedural ISP images bias raw TruFor scores (`0.7658` / `0.8744` auth mean vs `0.3396` / `0.1315` natural). `TrustMark Q` `>= 1024 px` attenuates (`0/4` at `5.794` margin threshold, mean `4.659`).

| Hybrid Baselines & Ablations (`M06`) | Selective Risk vs Coverage Trade-Off (`M06`) |
|---|---|
| ![M06 hybrid ablation comparison](./experiments/hybrid-fusion/figures/ablation_comparison.png) | ![M06 selective risk coverage tradeoff](./experiments/hybrid-fusion/figures/risk_coverage_tradeoff.png) |

### Passive Forensic Pilot Localization & Failure Modes (`M05`, `16` Source Clusters, `100` Assets)

- **Pilot `pilot_eval` (`trufor_research`, `n=48` non-synthetic):** Image AUROC `0.7500` (`95%` CI `[0.6463, 0.8759]`), Pixel IoU `0.6877`, Pixel F1 **`0.8004`**, Pixel AUPRC `0.8582`, Selective AURC `0.1520` (`50%` coverage risk `0.1667` vs `0.3333` full), **Benign-Edit FPR `0.2500`** (`calibration -> eval` ECE `0.1022 -> 0.1511`).
- **Adversarial Sensitivity (`20` perturbation families):** `gaussian_blur_s1.5` drops manipulated TruFor score (`0.7226 -> 0.5270`) and reliability (`0.9658 -> 0.8139`); `rotate_5deg` elevates authentic false-positive score (`0.2679 -> 0.8155`); `C2PA ES256` signing produces `0.000000` pixel/score delta.

| Spatial Merkle Tamper Localization (`M03`) | Passive Forensic State Overlay on Q60 Splice (`M05`) |
|---|---|
| ![Spatial tamper localization map](./experiments/spatial-signing/visualizations/map_tampered_tile_0_0.png) | ![Passive forensic splice overlay](./experiments/forensics-benchmark/figures/qual_fsrc_06_chelsea_splice_q60.png) |

| Watermark Robustness Across Perturbation Families (`M04`) | Selective Risk-Coverage Curves (`M05`) |
|---|---|
| ![Watermark family robustness comparison](./experiments/watermark-robustness/plots/family_recovery_comparison.png) | ![Passive forensic risk-coverage curves](./experiments/forensics-benchmark/figures/risk_coverage_curves.png) |

---

## 20. Security Assumptions

- Offline execution defaults (`strict_offline`) block remote C2PA manifest URIs, OCSP/CRL fetches, and AIA dereferencing unless explicitly opted in.
- Test PKI anchors (`*.test`) are never accepted by user/production trust profiles.
- Offline watermark registry resolution requires cryptographic soft-binding agreement inside the signed active C2PA manifest (`SEC-M05-01`).
- **Transparent Upstream Advisory Disclosure:** Transitive `RUSTSEC-2023-0071` (`rsa 0.9.10` via `c2pa`), `RUSTSEC-2026-0543` (`chrono 0.4.45`), and `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4`) remain **unsuppressed** in `deny.toml` and CI security logs ([`reports/mission-05/security-findings.md`](./reports/mission-05/security-findings.md)).

## 21. Research Limitations

- Passive forensics (`16.7%–41.7%` Benign-Edit FPR in pilot) is statistical anomaly evidence only, vulnerable to smoothing, affine rotation, and domain shift.
- `SAFIRE` ViT-B CPU latency (`18.9s–73.95s` per image on Ryzen 5 5600H) is practical for offline research audits, not interactive browser latency.
- Headless Chromium (`158.0.0.0`) verified WASM execution (`wasmExecOk = true`) while WebGPU returned `adapterAcquired = false`; interactive hardware WebGPU execution stays `[UNVERIFIED]`.
- Mission 05's `100`-asset corpus (`16` sources) is for development calibration and pilot testing; powered confirmatory H1–H3 evaluation (`>= 150` independent source clusters) is deferred until formal fusion freezes cleanly.

## 22. Development Roadmap

- **Missions 00–06 (`[VERIFIED]`):** Research foundation, C2PA + PKI, spatial Merkle proofs, watermarking, passive forensics, initial GitHub CI/Security publication, formal Belnap paraconsistent v2 fusion, unified four-signal orchestrator, and frozen M07 protocol complete.
- **Mission 07+ (`[PROPOSAL]`):** Powered `>= 150`-source confirmatory benchmark (`H1–H3`), compact permissive localization models (`< 50 MB`), video/BMFF forensics, and hardware WebGPU / MV3 browser prototype.

## 23. Citation Instructions

See [`CITATION.cff`](./CITATION.cff) for structured software citation metadata (do not invent external DOIs or publication venues while under independent development):

```bibtex
@software{Singh2026CRYPTOLENS,
  author = {Singh, Aaryan},
  title  = {CRYPTOLENS: A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision},
  year   = {2026},
  url    = {https://github.com/aaryx/CRYPTOLENS}
}
```

## 24. Contributing Guidelines

Contributions are welcome under [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md), and [`RESEARCH_CHARTER.md`](./RESEARCH_CHARTER.md). Never open PRs containing secrets, unverified benchmark claims, private imagery, or binary checkpoints.

## 25. License and Third-Party Notices

- Project repository license: **[Apache License 2.0](./LICENSE)** (`crates/*` dual-licensed `MIT OR Apache-2.0`; Python reference modules `MIT`).
- See **[`NOTICE`](./NOTICE)** for mandatory third-party attributions (`CC-BY-SA-4.0` Trail of Bits skills, `MIT`/`Apache-2.0` skills, `scikit-image` / Middlebury 2014 fixture attribution, and non-bundled model weight restrictions including `GRIP-UNINA` Nonprofit-Only `TruFor`).

## 26. Author Information

- **Author & Lead Researcher:** Aaryan Singh ([`@aaryx`](https://github.com/aaryx))
- **Security Reporting:** Private GitHub Security Advisories at [`aaryx/CRYPTOLENS/security`](https://github.com/aaryx/CRYPTOLENS/security) (see [`SECURITY.md`](./SECURITY.md))
