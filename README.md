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

| Track | Current Status (`Mission 00` – `Mission 07: VERITAS`) | Public Distribution Note |
|---|---|---|
| C2PA Provenance & Offline PKI Trust | **Implemented & Externally Checked** (`cryptolens-provenance`, `cryptolens-policy`) | Bounded JPEG/PNG ingestion + `c2pa-rs 0.92.5` + explicit trust anchors; verified on `15` upstream `c2pa-rs` fixtures |
| Authenticated Spatial Integrity | **Implemented & Benchmarked** (`cryptolens-spatial`) | SHA-256 domain-separated tile Merkle trees + full/selective proofs |
| Robust Watermark Recovery & Offline Registry | **Implemented & Swept** (`cryptolens_ref.watermark`) | BCH(100,61,5) locator + offline registry + `TrustMark Q` ONNX; evaluated across `15` transformation regimes |
| Passive Forensic Localization | **Evaluated in Stratified Domains** (`cryptolens_ref.forensics`) | Classical suite + `SAFIRE` (`CC-BY-4.0`, `4.30 GB` OS Peak RSS) / `TruFor` (`[RESEARCH-ONLY]`, `0.7979` F1 natural vs `80%` FPR procedural) |
| Paraconsistent Hybrid Evidence Fusion & Orchestrator | **Confirmatory Benchmarked (`NEXUS v2`)** (`fusion_v2`, `dependency_graph`, `orchestrator`) | `H1` & `H2` confirmed across `N=170` natural/public source clusters ($p < 10^{-9}$ Holm); **`H3` selective-risk null ($p=1.0$) disclosed honestly** |
| Browser Inference / Chrome MV3 Extension | **Experimental / Planned** | Headless Chromium WASM C2PA/Spatial verified; hardware WebGPU `[UNVERIFIED]`; MV3 extension planned |
| Video Temporal Forensics & Compact Passive Model (`<50 MB`) | **Planned (`Mission 08`)** | Deferred pending `< 50 MB` Apache-2.0/MIT localizer & BMFF video evaluation |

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

    NORM --> REC["Belnap 4-Valued Reconciliation + Corroboration DAG (`fusion_v2`)"]
    REC --> REP["Draft 2020-12 Uncertainty-Preserving Verification Report"]
```

### 7.1 Belnap Claim-State Fusion, Trust Boundary, Leakage Hygiene & Confirmatory Flow

```mermaid
flowchart TD
    subgraph TrustBoundary["Zero-Egress Local Trust Boundary"]
        direction TB
        ATOMS["Typed EvidenceRecord[] + Dependency IDs"] --> DAG["Cycle-Safe Corroboration DAG (`MAX_NODES=256`)"]
        DAG --> BEL["Belnap 4-Valued Per-Predicate Claims (SUPPORTED / OPPOSED / BOTH / NEITHER)"]
        BEL --> TAX["Discrepancy Taxonomy (`CF-01..09`, `TP-01`, `OP-01`)"]
        TAX --> ABST{"Established Hard/Trust Violation?"}
        ABST -- "Yes" --> PRES["Preserve Violation (`INVALID_PROVENANCE` / `SPATIAL_VIOLATION` / `UNTRUSTED_SIGNER`)"]
        ABST -- "No + Degraded/Ambiguous" --> REFUSE["Explicit `ABSTAIN` (Never Fabricate Certainty)"]
        ABST -- "No + Clean" --> VER["Verified Provenance or `LOW_ANOMALY_NO_PROVENANCE`"]
    end
```

```mermaid
flowchart LR
    SRC["190 Independent Source Clusters (`160` CC0 + `10` BSD-0 + `20` Procedural Controls)"] --> DEDUP["Exact SHA-256 + 64-bit pHash (Hamming > 8) & Stem Deduplication"]
    DEDUP --> SPLIT["Frozen Config & M06 LOO-CV Calibration (`sha256` Locked)"]
    SPLIT --> SEAL["Blinded 4-Signal E2E Inference -> `sealed_predictions_v1.jsonl` + Lock"]
    SEAL --> JOIN["Cluster-Level Aggregation (`source_cluster_id`) + Exact Clopper-Pearson & Holm Tests"]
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
├── scripts/              # Model acquisition (--verify-only), M07 dataset fetch, skill & mutation validators
├── datasets/             # Pilot (48), forensics dev/cal (100), & M07 source/cohort manifests (raw images gitignored)
├── experiments/          # Reproducible C2PA, spatial, watermark, forensics, NEXUS pilot & M07 VERITAS suite
├── fuzz/                 # 5 Linux libFuzzer harnesses (ingestion, c2pa, reconcile, spatial)
├── tests/                # Python unit, property, schema, privacy, stats integrity & Rust parity tests
├── docs/                 # Architecture ADRs, specifications, threat models, dataset cards & repro guides
├── research/             # Verified BibTeX, literature reviews, novelty matrices, rare-event & frozen protocols
└── reports/              # Mission 00–07 verification, confirmatory stats, peer review & publication reports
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

# Full Python + differential + M07 stats integrity test suite (572 tests locally; ONNX tests skip if weights absent)
.\.venv\Scripts\python.exe -m pytest tests -rs -v --cov=cryptolens_ref --cov-branch

# Verify 18/18 M07 benchmark-integrity mutants cleanly in isolated copy
.\.venv\Scripts\python.exe .\scripts\run_m07_mutation_campaign.py

# Verify 71 project skills & routing rules (read-only CI check)
.\.venv\Scripts\python.exe .\scripts\validate_skills.py --check
.\.venv\Scripts\python.exe .\scripts\test_skill_activation.py
```

---

## 19. Verified Experimental Results (Missions 00–07)

| Milestone | Scope Verified (`[VERIFIED]`) | Key Measured Outcomes |
|---|---|---|
| **M01–M02 (`AXIOMA`)** | C2PA + Offline PKI + Rust Parity | `207` tests; `42` adversarial C2PA variants; `1,000` seeded parser mutations; `30/30` Rust mutants killed; `0` outbound sockets; `4/4` WASM/native parity |
| **M03 (`SPATIUM`)** | Spatial Merkle Commitments + `c2pa-rs` Binding | `329` tests; `44` spatial adversarial fixtures; `32/32` spatial mutants killed; `5,000` deterministic mutations |
| **M04 (`SIGNUM`)** | Watermarking (`TrustMark Q` ONNX + DCT-QIM + Registry) | `460` tests; TrustMark `47/54` vs DCT-QIM `19/54`; `14/14` differential watermark parity; `16/16` spatial catch on transplantation |
| **M05 (`SPECTRA`)** | Passive Forensics (Classical + `SAFIRE` + `TruFor` ONNX) | `583` tests (`374` Py + `209` Rust); `54/54` parity tests; `32/32` M05 mutants killed (`100%`) |
| **M06 (`NEXUS`)** | Formal Belnap v2 Fusion, Orchestrator & Pilot | `722` tests (`506` Py + `216` Rust); `71/71` v2 parity; `576` exhaustive invariants; `32/32` M06 mutants killed; `0.0000` MVR pilot |
| **M07 (`VERITAS`)** | Confirmatory `N=190`-Cluster Study, Adversarial Sweep & OS Profiling | **`788` tests** (**`572` Py** `92%` branch cov + **`216` Rust**); **`18/18` (`100%`)** benchmark-integrity mutants killed; **`1,140`** real-pixel cohort assets (`N=170` natural/public + `20` procedural); **`300`**-image transformation sweep; **`15`** `c2pa-rs` fixtures; **`0`** outbound HTTP/DNS/socket calls |

### Confirmatory Empirical Benchmark (`M07`, $N = 170$ Independent Natural + Public Source Clusters, $1,020$ Assets)

| Comparator (`M07-T10`, Frozen `threshold=0.61`) | `MVR_MAJOR_FULL` $\downarrow$ | Coverage | `SELECTIVE_RISK` $\downarrow$ | `CONFLICT_DET` $\uparrow$ | `FPR_BENIGN` $\downarrow$ | Holm-Adjusted vs `v2` |
|---|---:|---:|---:|---:|---:|---|
| **`cryptolens_v2_nexus_abstain`** *(Proposed)* | **`0.0049`** `[0.0010, 0.0098]` | `0.9265` | `0.0402` `[0.0286, 0.0521]` | **`0.7401`** `[0.6743, 0.8000]` | **`0.0000`** *(CP $\le 0.0215$)* | Reference (`5/170` clusters any-MVR) |
| `calibrated_crypto_gated_v2` *(Fairness-hardened)* | `0.1108` `[0.0990, 0.1225]` | `0.9441` | `0.1755` `[0.1553, 0.1951]` | `0.0000` | `0.0000` | **`H1b` Confirmed** ($p < 10^{-12}$, Newcombe $+0.6353$) |
| `simple_rule_based_fusion` | `0.1108` `[0.0990, 0.1225]` | `0.6520` | `0.1955` `[0.1600, 0.2330]` | `0.0000` | **`0.1793`** `[0.1247, 0.2380]` | **`H2` Confirmed** ($p = 4.66 \times 10^{-10}$, Newcombe $+0.1941$) |
| `cryptolens_v1_reconcile` | `0.1824` `[0.1598, 0.2059]` | `0.8912` | `0.1760` `[0.1541, 0.1969]` | `0.4890` | `0.0000` | **`H1c` Confirmed** ($p < 10^{-12}$) |
| `calibrated_statistical_fusion` | `0.3333` `[0.3127, 0.3539]` | `0.9186` | `0.4055` `[0.3842, 0.4256]` | `0.0000` | `0.0000` | **`H1a` Confirmed** ($p < 10^{-12}$) |
| `ablation_without_abstention` *(Forced `coverage=1.0`)* | `0.0049` | `1.0000` | **`0.0382`** | `0.7401` | `0.0000` | **`H3` NULL** ($p = 1.0000$ cluster Wilcoxon) |

- **Honest Failure, Null & Rare-Event Disclosure (`M07-T11` / `T16`):**
  - **H3 Selective Risk Null:** Abstention (`92.65%` coverage) yielded `0.0402` selective risk vs `0.0382` forced classification ($p = 1.0$) because forced refusal fallback on `<64px` benign inputs was not penalized as false tamper accusation. Abstention enforces refusal honesty on unreadable inputs rather than improving covered binary risk here.
  - **5 Observed `v2` Major Violations (`MVR=0.0049`):** `3` JUMBF box-header erasures downgraded to `ABSENT`, and `2/56` `CF-01` fixtures attenuated TrustMark Q below threshold `5.794`, demonstrating watermarks are non-infallible.
  - **Rare-Event Clopper–Pearson Upper Bounds (`M07-T11`):** Zero observed benign FPs in `170` clusters bounds true cluster FPR only to $\le 0.0215$ (`one-sided <= 0.0175`); zero MVR on `20` procedural ISP clusters bounds true risk to $\le 0.1684$ (`one-sided <= 0.1391`).
  - **Real Neural Localization & OS Peak RSS (`M07-T13` / `T14`):** `TruFor` (`[RESEARCH-ONLY]`, `N=40` natural): **`0.9175` Image AUROC**, **`0.7979` Pixel F1**, `3.98 s`, `691.3 MB` OS Peak RSS, vs **`0.8000` Authentic FPR** on procedural ISP (`N=20`, replicating `RR-M06-02`). **`SAFIRE` (`CC-BY-4.0`, `N=8`):** `0.6470` Pixel F1, `22.1–31.5 s`, **`3,168–4,298 MB` (`3.17–4.30 GB`) OS Peak Working Set** vs `220 MB` Python `tracemalloc`.
  - **Transformation Sweep (`300` images, `M07-T09`):** TrustMark Q survives JPEG `95/82/60/40` at `100%/95%/75%/55%`, resize `0.75x` at `100%`, yet drops to **`30%`** at `75%` crop and **`0%`** at `50%` crop; Gaussian blur (`r=1.5`) evades classical passive detection `20/20` (`0%`).

| Baseline Comparison (`N=170` Clusters) | Confirmatory 7-Component Ablations (`M07-T12`) |
|---|---|
| ![M07 baseline comparison](./experiments/mission-07/plots/fig1_baseline_comparison.png) | ![M07 ablation forest](./experiments/mission-07/plots/fig2_ablation_forest.png) |

| Risk-Coverage Frontier (`N=170` Clusters) | Adversarial & Benign Transformation Sweep (`N=300`) |
|---|---|
| ![M07 risk coverage frontier](./experiments/mission-07/plots/fig3_risk_coverage_frontier.png) | ![M07 adversarial robustness](./experiments/mission-07/plots/fig4_adversarial_robustness.png) |

| Research-Only TruFor Natural vs Procedural ISP Stratum (`M07-T13`) | Statistical Power Curves (`M07-T03`) |
|---|---|
| ![M07 passive stratum localization](./experiments/mission-07/plots/fig5_passive_stratum_localization.png) | ![M07 statistical power curves](./experiments/mission-07/power-analysis/power_curves.png) |

---

## 20. Security Assumptions

- Offline execution defaults (`strict_offline`) block remote C2PA manifest URIs, OCSP/CRL fetches, and AIA dereferencing unless explicitly opted in.
- Test PKI anchors (`*.test`) are never accepted by user/production trust profiles.
- Offline watermark registry resolution requires cryptographic soft-binding agreement inside the signed active C2PA manifest (`SEC-M05-01`).
- **Transparent Upstream Advisory Disclosure:** Transitive `RUSTSEC-2023-0071` (`rsa 0.9.10` via `c2pa`), `RUSTSEC-2026-0543` (`chrono 0.4.45`), and `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4`) remain **unsuppressed** in `deny.toml` and CI security logs ([`reports/mission-05/security-findings.md`](./reports/mission-05/security-findings.md)).

## 21. Research Limitations

- Passive forensics (`16.7%–41.7%` Benign-Edit FPR in pilot) is statistical anomaly evidence only, vulnerable to smoothing, affine rotation, and domain shift.
- `SAFIRE` ViT-B CPU latency (`22.1–31.5 s` cold/batch) and OS Peak Working Set (`3.17–4.30 GB` measured via `GetProcessMemoryInfo`) preclude mobile/browser deployment without compact `< 50 MB` distillation (`Mission 08`).
- `TrustMark Q` collapses under `50%` cropping (`0/20`) and loses `3.6%` (`2/56`) natural `CF-01` cases below fixed `5.794` margin.
- Headless Chromium (`158.0.0.0`) verified WASM execution (`wasmExecOk = true`) while WebGPU returned `adapterAcquired = false`; interactive hardware WebGPU execution stays `[UNVERIFIED]`.
- Confirmatory `H3` hypothesis (`SELECTIVE_RISK_COVERED`) returned null ($p = 1.0$) on `N = 170` source clusters, and controlled manipulations over real natural sources do not substitute for unlabelled wild platform scraping.

## 22. Development Roadmap

- **Missions 00–07 (`[VERIFIED]`):** Research foundation, C2PA + PKI, spatial Merkle proofs, watermarking, passive forensics, initial GitHub CI/Security publication, formal Belnap v2 fusion, and powered `N=190`-cluster confirmatory empirical benchmark (`H1` & `H2` confirmed; `H3` honestly null) complete.
- **Mission 08+ (`[PROPOSAL]`):** Compact permissive localization models (`< 50 MB`) with sliding-window tiling, crop-resilient soft-binding watermarking, video/BMFF forensics, and hardware WebGPU / Chrome MV3 prototype.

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
