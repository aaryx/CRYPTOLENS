# Updated Novelty Matrix (`M01-T03`)

Incorporates Mission 01 targeted review of `Nemecek2026` (`2603.02378`), `Ziglio2026` (`2610.38639`), `Awan2026` (`2608.07063`), `Golaszewski2026` (`2604.24890`), `Coniglio2023` (Belnap/evidence logics), `Sentz2002` (D-S conflict paradoxes), and `Geifman2017` (selective classification).

| Feature / Axis | `c2patool` / `c2pa-rs` | `provcheck v1.5.0` | `Nemecek2026` (`2603.02378`) | `Ziglio2026` (`2610.38639`) | `IMDL-BenCo` / `TruFor` | `PhotoProof` / `VerITAS` | **CRYPTOLENS (Proposed)** |
|---|---|---|---|---|---|---|---|
| **C2PA + PKI Offline Trust Separation** | Partial (SDK trust config) | Yes (offline + ATProto DID) | Binary C2PA pass/fail | Partial C2PA action parse | None | Camera signature only | **Yes (explicit math vs. signer trust vs. offline revocation state)** |
| **Spatial Integrity Reference Proofs** | Asset/region hash only | None | None | None | None | ZK edit proofs (high prover cost) | **Engineering baseline only** (explicit `ROOT_ONLY` vs. `FULL_LEAVES`; **non-novel**) |
| **Proactive Watermark Cross-Check** | Soft-binding API optional | Yes (brand WM check) | Yes (AI WM vs. C2PA) | None | None | None | **Yes (with fixed-FPR & transplantation caveat)** |
| **Passive Forensic Localization** | None | None | None | Image-level synthetic adaptation | **Core focus** (pixel F1/IoU) | None | **Calibrated + license-isolated sub-layer** |
| **Formal Conflict Preservation** | None | None (displays side-by-side) | **2-signal** (4-state C2PA+WM matrix) | None | None | None | **Multi-axis paraconsistent conflict relation across 7 evidence classes** |
| **Principled Selective Abstention** | No | No | No (4-class closed set) | No | Reliability map only | Binary verify | **Yes (degradation/OOD/offline-uncertainty abstention, AURC)** |
| **Anti-Score-Averaging Guarantee** | N/A | N/A | Discrete matrix | Score adaptation | Uncalibrated logits | N/A | **Formal lexical precedence invariants (no authenticity %)** |
| **Cross-Cohort MVR Benchmark** | No | No | C2PA+WM 3.5k split | Partial C2PA synthetic split | Passive IMDL only | Prover runtime only | **Cohort-stratified MVR / Risk-Coverage benchmark (`C1/C2/C3`)** |
