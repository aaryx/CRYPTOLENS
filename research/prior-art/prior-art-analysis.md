# CRYPTOLENS Prior-Art Analysis

## 1. Established Prior Art by Domain

### 1.1 Authenticated Regions, Merkle Trees & Transformation Proofs (Track B)
- **Block & Merkle Image Authentication**: Dividing images into blocks/tiles and signing a Merkle root is standard textbook data authentication (established in early fragile/block authentication and C2PA region-of-interest/asset hashing). It is **NOT novel** on its own. Moreover, a signed Merkle root alone cannot localize modifications unless authenticated leaf digests or sibling inclusion proofs are preserved alongside the image.
- **Redactable & Sanitizable Signatures (`Ateniese2005Sanitizable`, `Kundu2012Redactable`)**: Formally solve authorized block removal/redaction without invalidating the issuer's signature and prevent structural leakage.
- **Zero-Knowledge Transformation Proofs (`Naveh2016PhotoProof`, `Kang2022ZKIMG`, `Datta2025VerITAS`, HyperVerITAS, `Awan2026SoftRedaction`)**:
  - *PhotoProof* (IEEE S&P 2016) proved permissible edits over signed images via PCD zk-SNARKs.
  - *ZK-IMG* (2022) and *VerITAS* (IEEE S&P 2025, scaling to 30+ MP via lattice commitments) achieve cryptographic proof of valid crops/resizes/color edits without trusting the editor or leaking hidden pixels.
  - *Soft Redaction* (`Awan2026SoftRedaction`, ECCV 2026) applies ZKPs directly to C2PA assertions.
  - **Gap Remaining**: ZK image proof systems face high prover memory/compute cost (making mobile/browser *proving* impractical on 8 GB devices) and still fail when media enters the wild with *no* initial camera attestation.

### 1.2 Watermark-Assisted Provenance & Localized Watermarking (Track D)
- **Soft Bindings (`Bui2023TrustMark`, `Balan2023EKILA`, `Simmons2024BroadcastProvenance`, CAI Soft Binding API)**: Recover C2PA manifests via robust neural watermarks or perceptual hashes when metadata is stripped.
- **Localized Proactive Tamper Watermarks (`Sander2024WatermarkAnything`, `Zhang2024EditGuard`, `Wu2026LIDMark`)**: Embed spatial multi-bit watermarks that both localize edits and recover payload IDs—demonstrating strong overlap with proactive spatial integrity, though fragile against white-box removal/transplantation (`An2024WAVES`, `Saberi2023RobustnessLimits`) and inapplicable to unwatermarked legacy media.

### 1.3 Passive Localization & Partial C2PA Forensics (Track A/C)
- **Passive IMDL (`Guillaro2023TruFor`, `Ma2024IMDLBenCo`, `Kwon2021CATNet`, `Chen2021MVSSNet`)**: Localize tampering on unsigned media without prior references, but suffer severe calibration error, benign post-processing false positives, cross-dataset drop, and 100%-synthetic blind spots.
- **Partial C2PA Forensics (`Ziglio2026PartialC2PA`)**: Uses incomplete/partial C2PA chains to adapt passive forensic detectors.
- **Desynchronized Provenance & Watermarks (`Nemecek2026AuthenticatedContradictions`)**: Directly identifies the "Integrity Clash" where valid C2PA claims contradict embedded AI watermarks.

## 2. Prior-Art Synthesis Conclusion

**What is NOT novel**:
1. Checking C2PA signatures locally (`c2patool`, `c2pa-rs`, `provcheck`).
2. Running passive tamper localization (`TruFor`, `IMDL-BenCo`).
3. Pairing C2PA + neural watermark lookup (`provcheck`, `TrustMark`/CAI Soft Bindings).
4. Hashing image tiles in a Merkle tree or proving crops in ZK (`PhotoProof`, `VerITAS`).

**What REMAINS genuinely open and defensible**:
1. Formalizing a **conflict-aware, typed evidence-reconciliation policy** spanning cryptographic hard bindings, PKI/offline trust state, spatial tile proofs, proactive soft-bindings, and calibrated passive forensics—explicitly handling *Integrity Clashes* (`Nemecek2026AuthenticatedContradictions`), offline trust uncertainty (`Golaszewski2026C2PA`), and selective abstention (`Geifman2017Selective`) without invalid score averaging.
2. Designing a **reproducible, adversarial multi-layer benchmark** measuring *misleading verdict rate* and *risk-coverage trade-offs* (rather than isolated AUROC) across compatible input-assumption cohorts (signed-reference vs. watermarked vs. unsigned legacy media).
3. Evaluating lightweight **exact-vs-perceptual spatial boundary semantics** in local-first WASM/Rust pipelines without misrepresenting perceptual similarity as cryptographic integrity.
