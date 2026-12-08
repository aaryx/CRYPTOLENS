# CRYPTOLENS Reference Engine Architecture (`M01-T13`)

**Package:** `src/cryptolens_ref/` (`0.1.0`)  
**Schemas:** `schemas/evidence.v1.schema.json`, `schemas/policy.v1.schema.json`, `schemas/verification-report.v1.schema.json`  
**Philosophy:** *Never assume authenticity. Establish evidence, verify integrity, and communicate uncertainty.*

## 1. Architectural Design & Epistemic Separation

`cryptolens_ref` implements CRYPTOLENS's **typed, paraconsistent, non-averaging evidence reconciliation core** cleanly decoupled from ML model weights (`TruFor`, `TrustMark`, `WAM`) and container decoders (`c2pa-rs`). No scalar authenticity percentage is computed anywhere in the engine (`Rule 16`).

```mermaid
flowchart LR
    Ingest["Bounded Pre-Decode Admission\npolicy.validate_media_bounds()"] -->|"PASS"| Collectors["Heterogeneous Evidence Producers\nC2PA / PKI / Spatial / Watermark / Passive"]
    Ingest -->|"FAILED_*"| OpState["EvidenceRecord (OPERATIONAL_STATE)"]
    Collectors --> Model["Typed EvidenceRecord\n(evidence.v1.schema.json)"]
    OpState --> Model
    Model --> Recon["Deterministic Reconciliation\nreconciliation.reconcile()"]
    Policy["PolicyConfig\n(policy.v1.schema.json)"] --> Recon
    Recon --> Axes["6 Independent Output Axes\n(Provenance, Trust, Integrity, Spatial, WM, Passive)"]
    Recon --> Conflicts["Pairwise Conflict Engine\n(CF-01 .. CF-06)"]
    Recon --> Abstain["Selective Abstention & Limitations\n(diagnostics.build_limitations)"]
    Axes --> Report["Verification Report\n(verification-report.v1.schema.json)"]
    Conflicts --> Report
    Abstain --> Report
```

## 2. Module Responsibilities

| Module | Role | Enforced Safety & Epistemic Guards |
|---|---|---|
| `evidence.py` | Immutable typed dataclasses (`EvidenceRecord`, `SubjectRegion`, `CalibrationInfo`, `ExecutionEnvironment`) | Rejects non-finite (`NaN`/`Inf`) or out-of-`[0,1]` unit floats, `bool`-as-float spoofing, `offline_strict` with `network_egress_allowed=True`, `is_probabilistic=True` on deterministic classes, and `ROOT_ONLY` proofs carrying `tile_coords`. |
| `policy.py` | `PolicyConfig` & `validate_media_bounds()` | Rejects `forbid_scalar_averaging=False`, invalid `mode`, unsafe FPR/threshold values, and non-int/`bool` bounds before decode (`FAILED_FILE_SIZE_BOUNDS`, `FAILED_INVALID_DIMENSIONS`, `FAILED_DECOMPRESSION_PIXEL_BOMB`, `DEGRADED_BELOW_MIN_DIMENSION`). |
| `claims.py` | `evaluate_provenance_axes()` | Maps `CRYPTOGRAPHIC_FACT` and `SIGNER_ASSERTION` separately onto `(provenance_status, content_integrity, claims_human_capture)`. Preserves `Rule 7`: `ABSENT` yields `NO_PROVENANCE`, never `INVALID_BINDING`. |
| `trust.py` | `evaluate_signer_trust()` | Separates cryptographic math validity from PKI signer trust (`REVOKED_SIGNER`, `EXPIRED_WITHOUT_TSA`, `UNTRUSTED_SIGNER`, `TRUSTED_OFFLINE_UNCHECKED`, `TRUSTED_REVOCATION_CHECKED`). Never upgrades `TRUSTED_VERIFIED` without `revocation_checked=True` under `offline_strict`. |
| `diagnostics.py` | `build_limitations()` & `make_conflict()` | Always emits `Rule 6` non-truthfulness disclosure; adds `Rule 7` (missing provenance), `Rule 8` (statistical passive indicator), offline revocation, `ROOT_ONLY` non-localizability, and abstention disclosures. |
| `reconciliation.py` | `reconcile()` | Sorts records by `evidence_id` (`INV-08`), rejects duplicates/mismatched `asset_id`/policy mismatch/`offline_strict` egress (`INV-10`), evaluates `_eval_spatial` (`INVALID` strictly preceding `UNAVAILABLE`/`FAILED`), detects `CF-01`..`CF-06`, computes non-mutually-exclusive `summary_labels` and lexical `primary_summary`. |
| `serialization.py` | Canonical JSON & JSON Schema Draft 2020-12 validation | `canonical_json()` enforces `sort_keys=True` and `allow_nan=False`; validates against `schemas/*.v1.schema.json`. |

## 3. Verification Boundary (Mission 01 vs. Mission 02)

- **Verified in Mission 01 (`[VERIFIED]`):** Deterministic state machine, schema conformance, `100%` statement coverage (`442/442` statements across `100` unit/adversarial/PBT/integration/privacy tests), real `c2pa-python 0.39.1` (`sdk 0.92.4`) / `c2patool 0.29.0` artifact ingestion parity across `13` fixtures, Merkle tile/proof mechanics, and `20/20` high-value semantic mutants killed.
- **Deferred to Mission 02 (`[PROPOSAL]`):** Rust reference crate (`cargo` + `wasm32`), pure-Rust bounded container parsers with WSL2 `cargo-fuzz`, real neural ONNX/WebGPU passive (`TruFor` / `IMDL-BenCo`) & watermark (`TrustMark` / `WAM`) adapters, and large-scale preregistered benchmark evaluation (`>= 150` source assets/cohort).
