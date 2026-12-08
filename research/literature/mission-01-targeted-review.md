# Mission 01 Targeted Literature Review (`M01-T03`)

- **Review Date**: 2026-12-08
- **Skills Activated**: `literature-review`, `research-lookup`, `citation-management`, `scientific-critical-thinking`, `hypothesis-generation`, `cryptolens-research-integrity`
- **Epistemic Transparency Rule**: Only sources whose full abstracts, official repositories, or primary OpenAlex/Crossref/arXiv records were directly inspected in Mission 00/01 are analyzed here. We explicitly distinguish **Abstract + Repo/Summary Verified** from **Full-Text Read** (full PDFs behind paywalls or unread in full are never cited as full-text assessed).

---

## 1. Targeted Assessment of Core Prior-Art Families

| Family / Work | Depth Assessed | Verified Technical Claims & Capabilities | Documented Limitations & Failure Modes |
|---|---|---|---|
| **C2PA Security Analysis (`Golaszewski2026C2PA`, `arXiv:2604.24890` / `ePrint 2026/804`)** | Abstract + summary verified | First independent formal-methods analysis of C2PA core protocols. Concludes evaluated C2PA specs fail claimed security goals and deployment requirements for trustworthy provenance. | Cautions against premature reliance in journalism, financial disclosures, or legal evidence without stronger trust-model & validator safeguards. |
| **Authenticated Contradictions (`Nemecek2026AuthenticatedContradictions`, `arXiv:2603.02378`, CVPR 2026)** | Full abstract verified | Formalizes the *Integrity Clash*: a single asset can carry a valid C2PA manifest asserting human capture while simultaneously embedding an AI watermark, constructed via permitted single-assertion omission. Cross-layer audit achieved 100% classification across 3,500 images (4 conflict states, 3 perturbations). | Models **2 modalities only** (C2PA metadata vs. invisible AI watermark). Does not model PKI offline revocation blindness, spatial reference proofs, or calibrated passive localizer abstention. |
| **Partial C2PA Forensics (`Ziglio2026PartialC2PA`, `arXiv:2610.38639`)** | Full abstract verified | Reconstructs recent tool operations from partial C2PA manifests (when unauthenticated images pass through C2PA tools) to adapt synthetic-image detectors against post-processing distribution shift. | Targets image-level synthetic detection adaptation; lacks multi-modality conflict policies and formal abstention semantics. |
| **Soft Redaction (`Awan2026SoftRedaction`, `arXiv:2608.07063`, ECCV 2026)** | Full abstract verified | Replaces sensitive C2PA assertions (location, biometric likeness, perceptual hash anti-spoofing) with millisecond-verifiable ZK distance proofs using Chebyshev polynomial approximations. | Privacy-preserving assertion proof layer; complementary to (not a substitute for) downstream verification policy. |
| **ZK Transformation Proofs (`Naveh2016PhotoProof`, `Kang2022ZKIMG`, `Datta2025VerITAS`)** | Full abstract (`ZK-IMG`) + IEEE/ePrint summaries (`PhotoProof`, `VerITAS`) | Proves edited images derive from camera-signed originals via permitted edits without revealing hidden pixels (`VerITAS` scales to 30+ MP via lattice hash commitments, IEEE S&P 2025). | Heavy prover memory/compute; provides zero signal for unsigned/unattested wild media. |
| **Passive Localization (`Guillaro2023TruFor`, `Ma2024IMDLBenCo`)** | Full abstracts + GitHub repos verified | `TruFor` fuses RGB + self-supervised `Noiseprint++` in a transformer yielding localization + reliability maps. `IMDL-BenCo` unifies 8 IMDL models, 2 protocols, and 15 metrics, exposing inconsistent thresholding in prior work. | `TruFor` weights carry **Nonprofit/Research-only** license (`grip-unina/TruFor`). Passive detectors remain statistical, fail on 100% synthetic images, and drop under cross-dataset/social recompression (`Saberi2023RobustnessLimits`). |
| **Proactive Watermarking (`Bui2023TrustMark`, `Sander2024WatermarkAnything`, `Fernandez2024VideoSeal`, `Wu2026LIDMark`, `An2024WAVES`)** | Full abstracts + GitHub repos verified | `TrustMark` (arbitrary-res GAN WM + RM), `WAM` (localized 32-bit messages down to 10% area), `VideoSeal` (temporal propagation), `LIDMark` (152-dim facial landmark-ID WM). | `WAVES` (`arXiv:2401.08573`) proves diffusion regeneration and combined attacks defeat modern watermarks; public detectors face transplantation risks (`Saberi2023RobustnessLimits`). |

---

## 2. Methodological Alternatives for Evidence Reconciliation

We rigorously compared four formal frameworks against CRYPTOLENS's **Typed, Lexical, Non-Averaging Paraconsistent Reconciliation Policy**:

### 2.1 Classical Dempster–Shafer Theory (DST) & Variants
- **Sources**: `Shafer1976Evidence`, `Sentz2002DST` (DOI `10.2172/800792`), `Denoeux2016DST` (DOI `10.1016/j.ijar.2016.07.010`), `Smets2008TBM` (DOI `10.1007/978-3-540-44792-4_28`).
- **Strengths**: Explicitly separates belief, plausibility, and ignorance (`m(\Theta)`), avoiding forced prior specification when provenance is absent.
- **Fatal Flaws for Media Verification**:
  1. **Zadeh's Conflict Paradox (`Sentz2002DST`)**: When two high-confidence sources contradict (e.g., valid C2PA human claim $m_1(H)=0.9$ vs. strong AI watermark $m_2(S)=0.9$, with $0.1$ residual on a third hypothesis $U$), Dempster's normalization $(1-K)^{-1}$ assigns $m(U)=1.0$—turning total contradiction into false certainty.
  2. **Independence Violation**: Passive clues (`JPEG DQT`, `Noiseprint++`, `TruFor`) share correlated image residuals; standard conjunctive combination double-counts correlated noise.
  3. **Category Collapse**: Mapping deterministic cryptographic verification (e.g., `COSE_Sign1` invalidation) onto scalar mass $0.99$ allows adversarial high-mass neural predictions to dilute or contest hard cryptographic falsification.

### 2.2 Bayesian Decision / Likelihood-Ratio Fusion
- **Strengths**: Optimal under known joint likelihoods $P(E_1,\dots,E_k \mid H)$ and well-specified priors $P(H)$.
- **Fatal Flaws**: Base rates $P(\text{manipulated})$ vary wildly across journalistic, OSINT, and consumer contexts; adaptive adversaries invalidate stationary likelihood ratios (`Saberi2023RobustnessLimits`); and binary cryptographic validity vs. offline unchecked OCSP revocation are logical/policy conditions rather than exchangeable random variables.

### 2.3 Selective Classification & Distribution-Free Calibration
- **Sources**: `Geifman2017Selective` (`arXiv:1705.08500`), `Guo2017Calibration` (`arXiv:1706.04599`), `Angelopoulos2021Conformal` (`arXiv:2107.07511`).
- **Role in CRYPTOLENS**: Essential **within probabilistic sub-layers** (passive localization, watermark bit-error confidence). Temperature scaling reduces Expected Calibration Error (ECE), while selective classification (`risk-coverage` trade-off) and conformal prediction provide mathematically grounded abstention gates when input degradation or domain shift destroys statistical reliability. However, they do not by themselves define cross-layer cryptographic vs. statistical conflict rules.

### 2.4 Paraconsistent / Belnap–Dunn Four-Valued (and Six-Valued) Logic
- **Source**: `Coniglio2023BelnapSixValued` (DOI `10.1007/s11225-023-10062-5`).
- **Why It Fits**: Belnap's lattice (`True`, `False`, `Both` = contradiction, `Neither` = missing/unknown) prevents *ex contradictione quodlibet* (explosion/normalization collapse). Contradictory signals (e.g., `Nemecek2026AuthenticatedContradictions` Integrity Clash) remain explicitly preserved as a **conflict state** rather than averaged away, and absent provenance (`Neither`) never triggers a tampering penalty (`Rule 7`).
- **CRYPTOLENS Synthesis**: CRYPTOLENS adopts a **multi-axis typed evidence ontology + paraconsistent conflict preservation + lexical epistemic-tier precedence + selective abstention** (using calibration strictly on probabilistic components, never on binary policy outcomes).
