# CRYPTOLENS Custom Skill Index

All 20 domain-specific skills authored for CRYPTOLENS under `.agents/skills/cryptolens-*/SKILL.md` (MIT License, v1.0.0, conforming to `agentskills.io` v1).

| # | Skill Name | Domain | Primary Responsibilities | Key Cross-Skill Links |
|---|---|---|---|---|
| 01 | `cryptolens-research-integrity` | Research Governance | Claim classification, citation traceability, novelty checks, negative results | `literature-review`, `citation-management`, `peer-review` |
| 02 | `cryptolens-c2pa-provenance` | Provenance | JUMBF structure, CBOR claims, hard/soft bindings, ingredients, spec deltas | `cryptolens-pki-trust-policy`, `cryptolens-media-parser-security` |
| 03 | `cryptolens-pki-trust-policy` | PKI & Trust | RFC 5280 paths, OCSP/CRL, RFC 3161 TSA, trust-list freshness, offline limits | `cryptolens-applied-cryptography`, `cryptolens-privacy-engineering` |
| 04 | `cryptolens-applied-cryptography` | Applied Crypto | Vetted primitives, domain separation, canonical CBOR/JCS, Wycheproof KATs | `sharp-edges`, `constant-time-analysis`, `wycheproof` |
| 05 | `cryptolens-spatial-integrity` | Spatial Proofs | Tile Merkle trees, coordinate/image binding, reference requirements, prior art | `cryptolens-applied-cryptography`, `property-based-testing` |
| 06 | `cryptolens-image-forensics` | Passive Forensics | JPEG DQT/double-JPEG, noise residuals, resampling, ISP false-positive screening | `cryptolens-tamper-localization`, `cryptolens-media-parser-security` |
| 07 | `cryptolens-tamper-localization` | CV Localization | Pixel segmentation, reliability maps, calibration, OOD synthetic limits, licenses | `cryptolens-model-governance`, `cryptolens-dataset-governance` |
| 08 | `cryptolens-watermarking` | Watermarking | Fragile/semi-fragile/robust watermarks, ECC, fixed-FPR, transplantation, WAVES | `cryptolens-adversarial-testing`, `cryptolens-model-governance` |
| 09 | `cryptolens-evidence-fusion` | Decision Theory | Typed evidence reconciliation, conflict states, abstention, correlation guard | `cryptolens-c2pa-provenance`, `cryptolens-evidence-reporting` |
| 10 | `cryptolens-adversarial-testing` | Adversarial Eval | Parameterized local attack suites, benign vs. malicious transforms, seed logs | `cryptolens-reproducibility`, `cryptolens-dataset-governance` |
| 11 | `cryptolens-reproducibility` | Reproducibility | Frozen configs, SHA-256 pinning, env snapshots, CIs, cross-backend parity | `experimental-design`, `statistical-analysis` |
| 12 | `cryptolens-dataset-governance` | Data Governance | Licenses, privacy/consent, mask validation, source-split & duplicate leakage | `exploratory-data-analysis`, `cryptolens-reproducibility` |
| 13 | `cryptolens-onnx-inference` | Inference Engine | Safe ONNX inspection, EP op support, quantization sensitivity, memory caps | `cryptolens-model-governance`, `cryptolens-wasm-webgpu` |
| 14 | `cryptolens-wasm-webgpu` | Browser Compute | WASM32 memory limits, WebGPU probing, `device.lost`, workers, native parity | `cryptolens-onnx-inference`, `cryptolens-browser-security` |
| 15 | `cryptolens-media-parser-security` | Parser Security | Bounded JPEG/PNG/MP4 parsing, overflow/zip-bomb defense, FFI & fuzz harnesses | `rust-best-practices`, `cargo-fuzz`, `harness-writing` |
| 16 | `cryptolens-privacy-engineering` | Privacy | Local-only execution, network-deny default, AIA/OCSP/remote-URI blocking, redaction | `cryptolens-pki-trust-policy`, `cryptolens-browser-security` |
| 17 | `cryptolens-browser-security` | Extension Security | Chrome MV3 minimal permissions, CSP, packaged WASM, message & XSS boundaries | `cryptolens-wasm-webgpu`, `cryptolens-privacy-engineering` |
| 18 | `cryptolens-evidence-reporting` | Forensic Receipts | Evidence schema, artifact/model version stamps, signed receipts, non-overclaiming | `cryptolens-evidence-fusion`, `cryptolens-applied-cryptography` |
| 19 | `cryptolens-video-forensics` | Video Analysis | MP4/BMFF inspection, bounded keyframe sampling, temporal aggregation, A/V split | `cryptolens-media-parser-security`, `cryptolens-watermarking` |
| 20 | `cryptolens-model-governance` | Model Governance | Code vs. weight licenses, SHA-256 pinning, CWE-502 pickle ban, model cards | `supply-chain-risk-auditor`, `cryptolens-onnx-inference` |
