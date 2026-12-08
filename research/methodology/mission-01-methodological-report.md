# CRYPTOLENS Mission 01 — Methodological Report & Peer Critique (`M01-T13`)

**Primary Skills Used:** `scientific-writing`, `peer-review`, `experimental-design`, `statistical-power`, `cryptolens-research-integrity`

## 1. Research Framing & Methodological Rationale

CRYPTOLENS addresses four structural failure modes observed across 55 inspected sources (`references.bib` + `paper-matrix.csv`):

1. **Cross-Layer Equivocation (`Integrity Clash`)**: `Nemecek2026AuthenticatedContradictions` (`arXiv:2603.02378`) shows valid C2PA manifests asserting human capture can coexist with invisible AI watermarks. Averaging heterogeneous scores or trusting only metadata fails.
2. **Math vs. Trust Conflation**: `c2pa-rs 0.92.4` reports `validation_state == "Valid"` when signature math succeeds under an untrusted CA chain (`C2PA-09`), and reports `"Trusted"` offline while skipping OCSP revocation (`signingCredential.ocsp.skipped`, `C2PA-03`). Policy logic must keep these distinct.
3. **Methodological Unsuitability of Classical Scalar Fusion**: Classical Dempster–Shafer (`Shafer1976Evidence`, `Sentz2002DST`) exhibits Zadeh's conflict paradox under total disagreement and assumes signal independence violated by correlated pixel forensics. Bayesian likelihood ratios collapse under unstable cross-context base rates. CRYPTOLENS therefore adopts a **Belnap-inspired paraconsistent typed ontology** (`Coniglio2023BelnapSixValued`) paired with selective abstention (`Geifman2017Selective`).
4. **Confounded Cohort Evaluation**: Existing benchmarks conflate unauthenticated wild images with C2PA-signed or watermarked streams. The preregistered protocol (`research/methodology/benchmark-preregistration.md`) separates `Cohort C1` (Signed-Reference), `Cohort C2` (Prior-Watermarked), and `Cohort C3` (Unauthenticated Wild), measuring **Misleading Verdict Rate (MVR)**, **AURC**, **ECE**, and **IoU/F1**.

## 2. A Priori Power & Cluster Design Basis

- `experiments/statistical-power/run_power_analysis.py` (`power_summary.json`) establishes design targets **before empirical benchmark data collection** (`alpha_family = 0.01`, `4` Holm-adjusted primary tests => `alpha_step1 = 0.0025`, `80%` target power, clustered by `source_asset_id` across `6` perturbation variants/source).
- For `SESOI >= 0.08` MVR reduction at `ICC = 0.40` (conservative clustering design effect `3.0`), **150 independent `source_asset_id` clusters (`900` observations) per cohort** achieves analytical & cluster-MC power targets.
- Small pilot (`datasets/pilot/`, `48` assets across `6` sources: `32` `pilot_dev`, `16` `pilot_eval`) exists **strictly for pipeline schema, leak-free splitting, and bounds verification**—zero accuracy/detector performance claims are drawn from it.

## 3. Formal Internal Peer-Review Critique (`peer-review` Protocol)

Following an adversarial self-audit of Mission 01 methodology, we record four explicit limitations and rival explanations:

| Critique Axis | Weakness / Threat to Validity | Required Mitigation (Mission 02) |
|---|---|---|
| **Synthetic-Only Empirical Coverage in M01** | `48`-asset pilot and `13` C2PA fixtures are 100% synthetic (`CC0-1.0`). Neural detector calibration/ECE and JPEG-social-pipeline distributions cannot be inferred from synthetic squares/gradients. | Acquire license-verified real-world & public benchmark corpora (`IMDL-BenCo`, WAVES/Diffusion, authentic RAW/JPEG streams) split strictly by `source_asset_id`. |
| **Passive / Watermark Signals Tested via Reference Stubs** | Reference engine M01 tests deterministic reconciliation over simulated `WATERMARK_OUTPUT` and `PASSIVE_FORENSIC_PREDICTION` records; real ONNX calibration shift under social recompression is unmeasured yet. | Implement real local ONNX adapters (`TrustMark`/`WAM` + `IMDL` baseline) and fit temperature-scaling/conformal calibrators strictly on `dev` folds before touching locked `eval` folds. |
| **Static Policy Thresholds vs. Tuned Trade-offs** | Default `passive_suspicion_threshold=0.5` and `watermark_max_fpr=1e-3` are uncalibrated priors before real dev-fold ROC/ECE fitting. | Tune abstention/threshold curves solely on `dev`, freeze `policy.v1` JSON hash before running preregistered paired McNemar/bootstrap tests. |
| **Windows Native Fuzzing & Headless WebGPU Gaps** | `cargo-fuzz` requires Linux/WSL2 (`Debian` VHDX broken locally), and Chrome `158` headless lacks hardware WebGPU without desktop GPU adapter flags. | Repair or provision dedicated Linux/WSL2 CI container for native fuzzing (`M02`); validate WebGPU parity on interactive desktop/GPU context plus CPU-WASM fallback. |
