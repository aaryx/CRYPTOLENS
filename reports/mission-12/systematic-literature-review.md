# CRYPTOLENS — Systematic Literature Review (`M12-T04`)

- **Skills Applied:** `research-lookup`, `literature-review`, `citation-management`, `peer-review`, `cryptolens-research-integrity`
- **Bibliographic Verification Sources:** `export.arxiv.org` API (`12` ePrint queries verified live `2026-12-15`), `api.crossref.org` (`10.1609/icwsm.v20i1.42749`), Google Scholar/IEEE/ACM metadata verified in [`research/bibliography/references.bib`](../../research/bibliography/references.bib) (`67` base entries + M12 updates).
- **Review Scope:** Systematic synthesis across 6 research streams required to situate CRYPTOLENS without fabricating venue, author, or novelty claims.

---

## 1. Stream-by-Stream Synthesis (Primary Verified Sources)

### 1.1 C2PA Security, Content Bindings & Provenance Vulnerabilities
- **C2PA Specification Evolution (`v2.1` Sep 2024; `v2.2` May 2025):** Formalizes JUMBF boxes, `COSE_Sign1` claim signatures, X.509 certificate chains, RFC 3161 TSA timestamps, `c2pa.hash.data` / `c2pa.hash.bmff.*` hard bindings, `c2pa.actions` assertions, and soft-binding resolution APIs (`spec.c2pa.org`).
- **Golaszewski et al. (2026, `arXiv:2604.24890`):** *Verifying Provenance of Digital Media: Why the C2PA Specifications Fall Short* (`11` authors, Cyber Defense Lab, UMBC) formally demonstrates specification gaps: validators improperly accepting revoked/weakened certificate paths, ambiguous contradictory status display, signature-vs-truthfulness conflation, and insufficient protection against premature high-stakes reliance in journalism/legal contexts.
- **Nemecek et al. (2026, `arXiv:2603.02378v3`):** *Authenticated Contradictions from Desynchronized Provenance and Watermarking* proves that because C2PA cryptographic signatures and invisible pixel watermarks are evaluated independently, a stripped-and-re-signed or washed asset creates an **Integrity Clash** (valid C2PA human-capture claim paired with an intact AI watermark). They evaluate 2-modality cross-layer auditing.
- **Ziglio et al. (2026, `arXiv:2610.38639`) & Omote (2026, `arXiv:2612.00061`):** Examine partial C2PA retention and AI-to-AI provenance laundering across distribution hops.
- **Trattner et al. (`ICWSM` May 2026, `DOI:10.1609/icwsm.v20i1.42749`):** Across $N = 6,114$ news readers in the US, UK, and Norway, C2PA labels significantly elevate perceived source credibility—underscoring why misleading validator errors or overconfident UI labels carry serious societal risk.

### 1.2 Authenticated Spatial Integrity & Proof-Carrying Transformations
- **PhotoProof (`Naveh & Tromer, IEEE S&P 2016`), ZK-IMG (`Kang et al., arXiv:2211.04775`), VerITAS (`Datta, Chen & Boneh, IEEE S&P 2025`):** Provide zero-knowledge cryptographic proofs of permissible transformations (`crop`, `resize`, `brighten`) without trusted editors; however, even `VerITAS` requires minutes of prover execution (`~3–13 min` on 30 MP captures) and does not provide post-hoc byte-level localized diff maps for unsigned/re-encoded consumer workflows.
- **Soft Redaction & Sanitizable Signatures (`Ateniese 2005`, `Kundu 2012`, `Awan & Collomosse 2026 arXiv:2608.07063`) & RFC 9162 (`Laurie et al. 2021`):** Domain-separated SHA-256 Merkle commitments enable `O(log T)` selective tile proofs and deterministic changed-tile localization in microseconds when an untrusted party holds a reference proof, while strictly separating exact cryptographic pixel identity from perceptual similarity (`Rule 9`).

### 1.3 Robust Invisible Watermarking & Adversarial Benchmarks
- **TrustMark (`Bui, Agarwal & Collomosse 2023, arXiv:2311.18297`):** Arbitrary-resolution universal GAN watermarking with BCH error-correcting soft-binding IDs compatible with C2PA (`MIT` code & weights); vulnerable on extreme resolution upscaling (`>768 px` downsampled attenuation) and center cropping (`50%` loss).
- **Watermark Anything (`Sander et al., ICLR 2025 / arXiv:2411.07231`), EditGuard (`Zhang et al., CVPR 2024`), LIDMark (`Wu, Wang & Guo 2026, CVPR 2026 / arXiv:2602.23523`), Video Seal (`Fernandez et al. 2024, arXiv:2412.09492`):** Extend robust recovery to multi-region masks (`WAM`), facial landmarks (`LIDMark` `152`-D), and temporal video propagation (`Video Seal`); however, proactive embedding is required at capture time (`missing != tampered`) and open decoders face gradient removal and watermark transplantation (`An et al., WAVES ICML 2024 / arXiv:2401.08573`).

### 1.4 Passive Image & Video Forgery Localization
- **TruFor (`Guillaro et al., CVPR 2023 / arXiv:2212.10957`):** Fuses RGB + self-supervised Noiseprint++ features with pixel anomaly, whole-image integrity, and reliability heads (`RESEARCH-ONLY` nonprofit license; strong splicing localization on natural scenes, but suffers domain-shift false alarms on procedural/synthetic ISPs and misses peripheral edits under naive center-crops).
- **SAFIRE (`Kwon et al., AAAI 2025 / arXiv:2412.08197`):** Point-prompted source partitioning (`Apache-2.0` code / `CC-BY-4.0` weights) strong on multi-source boundaries, but high transient RAM footprint during ViT-1024 encoding (`~3.7 GB` OS WS).
- **Standardized Passive Benchmarks & New Backbones (`IMDL-BenCo Ma et al., NeurIPS 2024 arXiv:2406.10580`; `Mesorch arXiv:2412.13753`; `SparseViT arXiv:2412.14598`; `RelayFormer arXiv:2508.09459`):** Exposed pervasive oracle-threshold leakage in prior IMDL evaluations and introduced non-semantic/mesoscopic backbones, yet passive neural detectors remain statistical estimators rather than cryptographic proofs and face cross-domain generalization limits on live compressed video.

### 1.5 Uncertainty Quantification, Selective Prediction & Paraconsistent Evidence Fusion
- **Calibration & Selective Classification (`Guo et al., ICML 2017`; `Geifman & El-Yaniv, NeurIPS 2017`; `Angelopoulos & Bates 2023`):** Temperature scaling and risk-coverage tradeoffs mitigate overconfident logits on homogeneous deep networks.
- **Four-Valued / Evidence Theory (`Belnap 1977`; `Coniglio & Rodrigues 2023`; `Shafer 1976`; `Jøsang 2016`):** Separates explicit truth, falsity, contradiction (`BOTH`), and ignorance (`NEITHER`), directly countering binary `Authentic vs. Fake` collapses and correlated double-counting (`Rule 16`).

### 1.6 Privacy-Preserving Client Execution
- Existing public media-authenticity web tools routinely upload user footage to cloud endpoints or trigger unconsented AIA/OCSP/remote-manifest fetches (`RFC 6960` tracking vector). Running deterministic Rust-to-WASM verification + client ONNX Runtime Web Workers behind strict `'self'` MV3 CSP remains an under-evaluated systems baseline across commodity 8 GB laptops.

---

## 2. Explicit Literature Gaps Identified (`M12-T04`)
1. **Fragmentation Across Four Technical Evidence Sources:** Cryptographic provenance (`C2PA`), selective spatial proofs, proactive watermarking (`TrustMark`/`VideoSeal`), and passive pixel/temporal forensics (`TruFor`/`SAFIRE`/optical flow) are almost exclusively studied in isolated silos.
2. **Score-Dilution & Blind-Trust Failures:** Scalar weighted averaging or naive rules allow unverified/laundered C2PA claims to override conflicting watermarks/spatial mismatches, or conversely penalize unsigned legacy media as manipulated.
3. **Lack of Cross-Language Verifiable Privacy & License Isolation:** Few systems enforce zero-network verification, strict permissive-vs-research license isolation, and byte-exact Python/Rust/WASM differential policy parity under memory bounds (`<= 8 GB`).
