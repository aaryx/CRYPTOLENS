# CRYPTOLENS Critical Literature Review (Tracks A–G)

- **Corpus Verified**: 51 academic/technical papers, 12 standards/technical reports, 28 repositories (27 live-SHA verified).
- **Epistemic Tagging**: `[VERIFIED]` denotes metadata/summary confirmed via API or primary doc in this session; full-text reading was limited to openly accessible summaries/READMEs and abstract screening where PDFs were not downloaded.

## Track A — Cryptographic Media Provenance (C2PA & Ecosystem)

`[VERIFIED]` The Coalition for Content Provenance and Authenticity (C2PA) standard has evolved through **v2.1** (Sep 2024, AI training disclosure assertions), **v2.2** (May 2025, video streaming & trust-list updates), and **v2.3** (Jan 2026, `trustListURI` and broadcast extensions). However, formal security and systems research reveals severe structural limitations:

1. **Formal Specification Vulnerabilities**: Golaszewski, Krawetz, Sherman et al. (`Golaszewski2026C2PA`, IACR ePrint 2026/804 & `arXiv:2604.24890`) performed the first comprehensive formal-methods analysis of C2PA, concluding that evaluated specifications fail several stated security goals (trust infrastructure, timestamping, validator consistency, and metadata-stripping resilience), warning against premature reliance in high-stakes journalism or legal contexts.
2. **Desynchronized Provenance & Watermarks ("Integrity Clash")**: Nemecek, He & Cheng (`Nemecek2026AuthenticatedContradictions`, `arXiv:2603.02378`, CVPR 2026) prove that because C2PA manifest verification and invisible pixel watermarking operate independently, a single image can carry a valid C2PA manifest asserting human capture while simultaneously containing an AI-generation watermark—creating authenticated contradictions via selective metadata omission.
3. **Partial Provenance & Soft Redaction**: `Ziglio2026PartialC2PA` (`arXiv:2610.38639`) exploits partial C2PA manifests (when unauthenticated images enter C2PA tools mid-lifecycle) to guide passive forensic adaptation, while `Awan2026SoftRedaction` (`arXiv:2608.07063`, ECCV 2026) replaces sensitive plaintext C2PA assertions with zero-knowledge proofs.
4. **User Misinterpretation**: Empirical work (`ICWSM2026C2PATrust`) confirms C2PA labels increase trust in digital news platforms, reinforcing HCI concerns that unlabeled media stripped of metadata is implicitly misread unless uncertainty is communicated explicitly.

## Track B — Cryptographic Spatial Integrity & Prior Art

`[VERIFIED]` Spatial authentication and transformation-tolerant image verification are **heavily established prior art**:
- **PhotoProof** (`Naveh2016PhotoProof`, IEEE S&P 2016) introduced Proof-Carrying Data (PCD) zk-SNARKs proving that an edited image derives from a signed original under permitted transformations (crops, rotations, brightness).
- **ZK-IMG** (`Kang2022ZKIMG`, 2022), **VerITAS** (`Datta2025VerITAS`, IEEE S&P 2025, `ePrint 2024/1066`, scaling to 30+ MP camera photos via lattice hash commitments), and **HyperVerITAS** (2026, reducing VerITAS's ~120 GB prover RAM) solve transformation-tolerant cryptographic proofs with zero-knowledge privacy.
- **Sanitizable & Redactable Signatures** (`Ateniese2005Sanitizable`, `Kundu2012Redactable`) established block-level authenticated disclosure and anti-leakage tree commitments decades ago.
- **Implication for CRYPTOLENS**: Plain Merkle trees over pixel tiles are an **engineering building block**, NOT a novel theoretical contribution. Moreover, a signed Merkle root alone cannot localize modifications without authenticated leaf hashes or inclusion proofs, and exact tile hashes break under benign social recompression.

## Track C — Passive Image & Video Forensics

`[VERIFIED]` Passive forensics analyzes unauthenticated media via sensor residuals (PRNU `Lukas2006PRNU`, CNN `Cozzolino2019Noiseprint`), DCT/CFA traces (`Ferrara2012CFALocalization`, `Kwon2021CATNet`, `Verma2020DoubleJPEG`), resampling periodicity (`Popescu2005Resampling`), and multi-view transformers (`Wu2019ManTraNet`, `Chen2021MVSSNet`, `Liu2022PSCCNet`, `Guo2023HiFiNet`, `Guillaro2023TruFor`).
- **Critical Benchmark Finding (`Ma2024IMDLBenCo`, NeurIPS 2024)**: Past passive IMDL evaluations suffered from inconsistent thresholding (oracle per-image F1 vs fixed thresholds) and dataset leakage.
- **Critical Vulnerability (`Saberi2023RobustnessLimits`)**: Passive AI-image detectors and forensic classifiers degrade sharply under cross-dataset domain shifts, JPEG recompression, computational photography post-processing, and adversarial perturbations, and splicing localizers fail conceptually on 100% synthetic images.
- **Licensing Constraint**: `TruFor` weights carry a **non-commercial/research-only** license (`grip-unina/TruFor`), restricting bundling into permissive OSS distributions.

## Track D — Digital Watermarking

`[VERIFIED]` Proactive watermarking spans classical semi-fragile authentication (`Preda2013SemiFragile`, `Qi2015SVDSemiFragile`), global neural soft-binding watermarks (`Bui2023TrustMark` MIT, `Zhu2018HiDDeN`, `Tancik2020StegaStamp`, `Fernandez2024VideoSeal` MIT), and localized/multi-purpose watermarks (`Sander2024WatermarkAnything` MIT, `Zhang2024EditGuard`, `Wu2026LIDMark` Apache-2.0).
- **Key Failure Mode (`An2024WAVES`, ICML 2024)**: WAVES demonstrates that diffusion regeneration and combined distortion pipelines break many existing watermarks.
- **Key Security Asymmetry**: Openly published watermark detectors/encoders allow white-box removal and **watermark transplantation** (forging a benign source's watermark onto manipulated pixels) unless bound cryptographically or via semantic soft-binding hashes. Proactive watermarking cannot evaluate arbitrary unsigned historical media.

## Track E — Evidence Fusion & Decision Theory

`[VERIFIED]` Averaging binary cryptographic verification with uncalibrated neural probability scores (`0..1`) is mathematically invalid. Foundational uncertainty frameworks—neural calibration/ECE (`Guo2017Calibration`), selective classification & risk-coverage abstention (`Geifman2017Selective`), conformal prediction (`Angelopoulos2021Conformal`), and Dempster-Shafer pitfalls (`Shafer1976Evidence`)—support **typed lexical policy precedence + calibrated selective abstention** rather than naive weighted scoring, explicitly blocking score-dilution attacks and correlation double-counting (cf. `Nemecek2026AuthenticatedContradictions`).

## Track F & G — On-Device Engineering & OSINT Practice

- **On-Device Compute**: Chrome MV3 forbids remote executable code and enforces CSP; WASM32 imposes a 4 GiB memory ceiling; headless/diverse browsers frequently lack hardware WebGPU (verified empirically on this host), making bounded tiled WASM CPU execution mandatory.
- **OSINT & Verification Workflows**: Investigative collectives (Bellingcat) and forensic reviews (`NISTIR-8354`, `NIST-MFC2018`) emphasize preserving original artifact hashes, separating raw observations from interpretive conclusions, and never equating automated metadata or heatmap outputs with courtroom admissibility or real-world truth.
