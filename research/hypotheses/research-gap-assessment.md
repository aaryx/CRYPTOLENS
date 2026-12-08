# CRYPTOLENS Research Gap Assessment

Based on our verified 51-paper literature corpus, 12 standards, and 28 repositories, five concrete, non-fabricated research and engineering gaps justify CRYPTOLENS:

1. **Gap 1 — Absence of Multi-Tier Conflict Reconciliation Beyond 2-Signal Clashes**:
   - `Nemecek2026AuthenticatedContradictions` (`arXiv:2603.02378`) identified C2PA-vs-watermark Integrity Clashes, and `Ziglio2026PartialC2PA` (`arXiv:2610.38639`) used partial C2PA to adapt synthetic detectors. However, **no formal policy unifies all four verification regimes**—(i) cryptographic hard bindings + PKI/offline trust policy, (ii) exact/reference spatial proofs, (iii) proactive soft-binding watermarks, and (iv) calibrated passive localization—into non-averaging epistemic tiers with explicit conflict diagnosis and abstention.
2. **Gap 2 — Misleading Certainty Under Offline & Degraded Conditions**:
   - `Golaszewski2026C2PA` (`arXiv:2604.24890`) documents real trust, revocation, and validator-consistency gaps in C2PA, while `ICWSM2026C2PATrust` shows provenance labels bias human trust. Existing tools either pass/fail C2PA mechanically (`c2patool`, `provcheck`) or display uncalibrated passive heatmaps (`Forensically`, `TruFor`), lacking selective classification (`Geifman2017Selective`) and abstention when offline revocation or severe recompression prevents safe attribution.
3. **Gap 3 — Cross-Paradigm Benchmarking Without Input-Assumption Conflation**:
   - `IMDL-BenCo` (`arXiv:2406.10580`) standardizes *passive* localization, and `WAVES` (`arXiv:2401.08573`) / `OmniSealBench` standardize *proactive* watermarking, yet **no reproducible benchmark evaluates misleading-verdict reduction across hybrid pipelines** while keeping signed-reference, prior-watermarked, and unauthenticated media cohorts strictly separated.
4. **Gap 4 — License-Clean Local-First Execution**:
   - High-accuracy passive localizers like `TruFor` ship under non-commercial/research-only checkpoint licenses (`grip-unina/TruFor`), creating a licensing barrier for permissive Apache-2.0/MIT open-source tools and local browser deployments.
5. **Gap 5 — Privacy-Silent Offline Verification vs. Real-Time Browser Hardware Limits**:
   - Browser extensions frequently rely on remote verification APIs or assume WebGPU hardware availability, whereas our empirical host probe shows headless/restricted Chromium lacks hardware WebGPU (`requestAdapter() == null` by default), requiring deterministic WASM fallback and strict offline privacy boundaries (`cryptolens-privacy-engineering`).
