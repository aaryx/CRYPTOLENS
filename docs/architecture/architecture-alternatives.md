# CRYPTOLENS Preliminary Architecture Alternatives & Decision Records

> Note: Production architecture is **not** prematurely frozen during Mission 00 (Section 17). Decisions below are provisional research-backed recommendations based on verified tooling, licensing, security, and hardware measurements.

## 1. Candidate Component Decomposition

1. **Bounded Media Ingestion Layer**: Magic-byte verification, JPEG/PNG/WebP/ISO-BMFF box scanning, `MAX_TOTAL_PIXELS` / `MAX_FILE_BYTES` / `zTXt` inflation caps (`cryptolens-media-parser-security`).
2. **Cryptographic Provenance Verifier**: C2PA JUMBF extraction, COSE signature math, `c2pa.hash.*` hard-binding checks, ingredient graph traversal (`cryptolens-c2pa-provenance`).
3. **PKI Trust-Policy Evaluator**: `RFC 5280` path checks, `RFC 3161` TSA validation, pinned trust-list freshness, `strict_offline` revocation handling (`cryptolens-pki-trust-policy`).
4. **Spatial Reference Integrity Verifier**: Optional domain-separated Merkle tile verifier (`ROOT_ONLY` vs `SUBSET_PROOFS` vs `FULL_LEAVES`), strictly separated from perceptual similarity (`cryptolens-spatial-integrity`).
5. **Proactive Watermark / Soft-Binding Adapter**: Pluggable ONNX watermark detector (Cohort C2 only) with fixed-FPR thresholding (`cryptolens-watermarking`).
6. **Passive Forensic Engine**: Pluggable license-clean classical cues + calibrated ONNX localizer (research-only gated for NC weights like TruFor) (`cryptolens-image-forensics`, `cryptolens-tamper-localization`).
7. **Typed Evidence Normalization & Conflict-Resolution Layer**: Lexical epistemic-tier policy engine (`VERIFIED_CRYPTO > PROACTIVE_HINT > PASSIVE_INDICATOR`), Integrity Clash flags, and selective abstention (`cryptolens-evidence-fusion`).
8. **Evidence-Report & Signed Receipt Generator**: Canonical JSON (`RFC 8785`) bundle separating `observations` from `fused_assessment` + privacy redaction (`cryptolens-evidence-reporting`, `cryptolens-privacy-engineering`).
9. **Adapters**: Local Benchmark Harness (Python), Native CLI (Rust), Chrome MV3 Offscreen/Worker Adapter (WASM + optional WebGPU).

## 2. Architectural Trade-Off Comparisons

| Decision Axis | Option A | Option B | Provisional ADR Recommendation |
|---|---|---|---|
| **Implementation Stack** | Python-only research | **Hybrid: Python Research Harness + Rust Core/WASM Engine** | **ADR-01: Hybrid (Python first for Mission 01–02 experiments; Rust core for parser/crypto/policy/WASM once research validates fusion rules)**. Reason: Python `.venv` (`numpy/scipy/onnxruntime/pytest/hypothesis`) is operational *now*, while Rust/MSVC is not yet provisioned; Rust provides memory-safe parsing + single-source WASM portability later. |
| **Inference Runtime** | PyTorch everywhere | **ONNX (`onnxruntime` native + `onnxruntime-web` WASM/WebGPU)** | **ADR-02: ONNX + SafeTensors only in verification engines**. Eliminates `CWE-502` pickle risk, decouples training from deployment, and enables browser execution with CPU WASM fallback. |
| **Spatial Verification** | Perceptual hashing alone | **Strict separation: Exact Merkle Tiles vs. Perceptual Soft-Bindings** | **ADR-03: Separate exact & perceptual regimes** (`Rule 9`). Perceptual matches never emit cryptographic integrity status. |
| **Evidence Fusion** | Scalar linear score averaging | **Typed Lexical Policy + Calibrated Selective Abstention** | **ADR-04: Typed Policy Engine** (`Rule 16`). Prevents score-dilution attacks and surfaces `CONFLICTING_EVIDENCE` (Integrity Clash) and `INDETERMINATE`. |
| **Browser Execution** | WebGPU-required | **WASM CPU Baseline + Progressive WebGPU Enhancement** | **ADR-05: WASM-first fallback**. Empirical probe showed headless Chrome `158` lacks hardware WebGPU by default (`requestAdapter() == null`); 8 GB host RAM also requires tiled bounded inference. |
| **Passive Model Licensing** | Bundle TruFor weights directly | **Core OSS uses permissive/classical only; NC research models via user opt-in plugin** | **ADR-06: Strict License Isolation**. Keeps future MIT/Apache-2.0 core legally clean while enabling TruFor/IMDL-BenCo evaluation in isolated research scripts. |
