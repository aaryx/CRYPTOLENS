# CRYPTOLENS Research Questions & Falsifiable Hypotheses

## 1. Epistemic Problem Separation (Non-Negotiable Taxonomy)

CRYPTOLENS explicitly distinguishes six distinct verification problems and prohibits conflating them:

1. **Authentication of signed claims** — Cryptographic fact relative to an embedded public key (`COSE_Sign1` / JUMBF claim digest).
2. **Evidence of file or pixel modification** — Cryptographic hard-binding hash (`c2pa.hash.data` / Merkle tile leaf) vs. post-edit mismatch.
3. **Signer trust** — PKI path validity (`RFC 5280`), EKU compliance, trust-list freshness, `RFC 3161` TSA timestamping, and revocation state (`RFC 6960` / offline unknown).
4. **Provenance recovery** — Probabilistic lookup via soft-binding perceptual hashes or proactive watermarks under calibrated FPR bounds.
5. **Passive manipulation suspicion** — Statistical signal anomalies (noise residuals, DCT inconsistencies, neural localization masks) without cryptographic proof.
6. **Real-world truthfulness** — Semantic/contextual truth of depicted events (**OUT OF SCOPE** for automated media cryptography/CV; e.g., staged real photographs remain cryptographically authentic).

---

## 2. Primary & Secondary Research Questions

- **Primary Research Question (RQ1)**: *Under a defined adversarial media-verification threat model, does a typed, conflict-aware local-first evidence-reconciliation policy combining cryptographic provenance, authenticated spatial references, proactive watermarks, and calibrated passive forensics significantly reduce misleading media-verification verdicts (false authenticity assurances and false tampering accusations) compared with standalone C2PA validation, standalone watermarking, standalone passive localization, and naive linear score averaging, at a bounded abstention rate?*
- **Secondary RQ2 (Conflict Resolution)**: *When cryptographic provenance and pixel-level signals disagree (e.g., Integrity Clashes where valid C2PA metadata coexists with AI watermarks or localized passive anomalies, or offline-unchecked PKI states), does lexical epistemic-tier precedence paired with explicit conflict flagging prevent score-dilution failures observed in scalar weighted fusion?*
- **Secondary RQ3 (Calibration & Selective Abstention)**: *Can post-hoc calibration and degradation-aware selective abstention reduce high-confidence errors on degraded social-recompressed and out-of-distribution (OOD) synthetic media across cross-dataset splits without dropping benign-edit coverage below operational utility?*
- **Secondary RQ4 (Local-First Privacy & Execution Trade-Offs)**: *What are the measurable accuracy, numerical parity, and latency (`p50`/`p95`) costs of executing bounded parsing, cryptographic verification, and ONNX inference entirely offline in native Rust/Python vs. browser WASM/WebGPU?*

---

## 3. Falsifiable Hypotheses

- **H0₁ (Primary Null Hypothesis)**: Across the stratified adversarial benchmark cohorts (holding input assumptions fixed per cohort), the CRYPTOLENS typed conflict-aware reconciliation policy does **not** reduce the Misleading Verdict Rate (MVR) compared with the best standalone baseline or naive scalar score averaging at matched coverage (`<= 0` improvement or `p >= 0.05` after Holm-Bonferroni correction).
- **H1₁ (Primary Alternative Hypothesis)**: The CRYPTOLENS typed reconciliation policy reduces MVR by a practically meaningful margin (`>= 25%` relative reduction in misleading errors) over standalone C2PA, standalone passive forensics, and naive score averaging at matched selective coverage (`>= 80%`), with statistically significant paired difference (`p < 0.01`, McNemar / paired bootstrap CI excluding 0).
- **H0₂ (Conflict / Score-Dilution Null)**: Under adversarial Integrity Clash and compromised/broken-binding inputs, scalar weighted averaging achieves an equal or lower critical security-error rate than lexical epistemic-tier reconciliation.
- **H1₂ (Conflict / Score-Dilution Alternative)**: Scalar weighted averaging exhibits non-zero critical security failures (allowing clean passive scores to mask broken bindings/Integrity Clashes), whereas typed lexical reconciliation achieves `0%` silent masking of detected cryptographic/clash violations.
- **H0₃ (Calibration & Abstention Null)**: Calibrated passive confidence + degradation-triggered abstention does not improve Risk-Coverage Area Under Curve (AURC) or Expected Calibration Error (ECE) on cross-dataset / recompressed splits over uncalibrated raw model logits.
- **H1₃ (Calibration & Abstention Alternative)**: Temperature/isotonic calibration plus degradation gating lowers ECE (`>= 30%` relative reduction) and improves AURC on cross-dataset and JPEG-recompressed splits.

---

## 4. Variables, Units, Baselines & Falsification Criteria

- **Experimental Unit**: Individual media asset instance `(asset_id, cohort, perturbation_condition)` clustered strictly by `source_asset_id` (no cross-split leakage).
- **Independent Variables**:
  1. Verification policy (`C2PA-only`, `Watermark-only`, `Passive-only`, `Naive-Linear-Average`, `CRYPTOLENS-Typed-Policy`).
  2. Input-assumption cohort (`C1: Signed-Reference`, `C2: Prior-Watermarked`, `C3: Unsigned-Wild`).
  3. Perturbation / attack family & intensity (benign JPEG Q=95/80/60, crop, metadata strip, Integrity Clash, exclusion tampering, splicing, diffusion inpainting).
  4. Execution backend (`Native CPU`, `Browser WASM`, `Browser WebGPU/SwiftShader`).
- **Dependent Variables**: Misleading Verdict Rate (MVR), False Positive Rate on benign edits, False Negative Rate on manipulations, Image AUROC, Pixel F1 / IoU, ECE, AURC, Abstention Rate, `p50`/`p95` latency, peak memory (MiB), native/browser delta, outbound network count.
- **Controlled & Confounding Variables**: Image resolution, codec/chroma subsampling (`4:2:0` vs `4:4:4`), compression quality history, EXIF orientation, source-dataset origin, offline network enforcement.
- **Explicit Falsification Criteria**:
  1. If `CRYPTOLENS-Typed-Policy` yields higher or statistically indistinguishable MVR vs. `Naive-Linear-Average` or standalone baselines at matched coverage -> **H1₁ is falsified**.
  2. If conflict detection fails to surface any Integrity Clash or broken-binding condition masked by passive scores -> **H1₂ is falsified**.
  3. If calibrated selective abstention increases misleading error rate among accepted predictions or degrades AURC -> **H1₃ is falsified**.
- **Assumptions & Limitations**: Automated verification never establishes real-world scene truthfulness; passive localizers are statistical and fail on 100%-synthetic inputs without provenance/watermarks; non-commercial research weights (e.g., TruFor) cannot be bundled in permissive OSS binaries.
