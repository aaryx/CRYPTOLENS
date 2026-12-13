# CRYPTOLENS Architecture Index

This directory contains the formal specifications, schemas, threat models, and architectural decision records guiding CRYPTOLENS across Missions 00–05.

## Core System Design
- [reference-engine-architecture.md](./reference-engine-architecture.md) — Python reference oracle and schema validation architecture (`M01`).
- [rust-workspace-adr.md](./rust-workspace-adr.md) — Modular Rust workspace boundaries (`cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, `cryptolens-spatial`, `cryptolens-fixtures`) (`M02`).
- [evidence-ontology.md](./evidence-ontology.md) & [evidence-semantics.md](./evidence-semantics.md) — Seven epistemic evidence classes and Draft 2020-12 schema semantics (`M01`).
- [formal-reconciliation-policy.md](./formal-reconciliation-policy.md), [conflict-resolution-matrix.md](./conflict-resolution-matrix.md), & [reconciliation-invariants.md](./reconciliation-invariants.md) — Deterministic multi-axis conflict-aware evidence reconciliation (`M01`–`M05`).

## Subsystem Architectures & Security Invariants
- **C2PA & Offline PKI Trust (`M02`):** [c2pa-adapter.md](./c2pa-adapter.md), [offline-trust-policy.md](./offline-trust-policy.md), [trust-store-management.md](./trust-store-management.md), [cryptographic-audit-reporting.md](./cryptographic-audit-reporting.md), [wasm-c2pa-feasibility.md](./wasm-c2pa-feasibility.md).
- **Authenticated Spatial Integrity (`M03`):** [spatial-security-invariants.md](./spatial-security-invariants.md), [c2pa-spatial-assertion.md](./c2pa-spatial-assertion.md).
- **Watermark Recovery & Combined Signing (`M04`):** [watermark-inference-architecture.md](./watermark-inference-architecture.md), [offline-provenance-registry.md](./offline-provenance-registry.md), [research-signing-workflow.md](./research-signing-workflow.md), [watermark-security-invariants.md](./watermark-security-invariants.md).
- **Passive Forensic Localization (`M05`):** [passive-localization-engine.md](./passive-localization-engine.md), [passive-vs-cryptographic-integration.md](./passive-vs-cryptographic-integration.md).
- **Paraconsistent Hybrid Evidence Fusion v2 (`M06: NEXUS`):**
  - [conflict-taxonomy-v2.md](./conflict-taxonomy-v2.md) — Explicit distinction between logical contradictions, temporal/scope differences, cross-signal discrepancies, trust violations, and operational anomalies.
  - [formal-evidence-semantics.md](../specifications/formal-evidence-semantics.md), [claim-ontology-v2.md](../specifications/claim-ontology-v2.md), & [cross-signal-discrepancy-rules.md](../specifications/cross-signal-discrepancy-rules.md) — Belnap 4-valued claim states, bounded cycle-safe dependency DAG (`MAX_GRAPH_NODES=256`, `MAX_GRAPH_EDGES=512`), and non-concealment abstention invariants.
- **High-Performance WASM, WebGPU & Capability Scheduler (`M08: FORGEMESH`):** [ADR-004-forgemesh-wasm-webgpu-runtime.md](./ADR-004-forgemesh-wasm-webgpu-runtime.md) — Typed capability descriptors, `FAST` / `BALANCED` / `DEEP_RESEARCH` bounded resource scheduler, `-Oz` Rust-to-WASM 8-endpoint verification core, WARP/SwiftShader anti-spoofing, and arena-free tiled inference.
- **Short-Video Provenance & Spatiotemporal Verification (`M09: CHRONOS`):** [ADR-005-chronos-video-temporal-engine.md](./ADR-005-chronos-video-temporal-engine.md) — Pure-Rust `#![forbid(unsafe_code)]` ISO-BMFF inspector & WebCodecs demuxer, C2PA BMFF provenance (`c2pa.hash.bmff*`), experimental temporal frame Merkle proofs, no-GPL streaming decode, `UNKNOWN_UNSAMPLED` gap accounting, and qualitative non-averaging video reconciliation.
- **Exploratory Alternatives:** [architecture-alternatives.md](./architecture-alternatives.md).
