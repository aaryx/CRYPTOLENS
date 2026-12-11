# Mission 07 Frozen Pre-Registered Evaluation Protocol (`M06-T15`)

**Status:** `[PROPOSAL]` — Pre-registered, frozen specification governing Mission 07 empirical execution. **No** Mission 07 held-out images or benchmark evaluations have been executed in Mission 06.

---

## 1. Pre-Registered Hypotheses & Endpoints

1. **H1 (Cryptographic & Trust Integrity Safety — Primary):** Under adversarial C2PA/PKI/spatial/watermark/passive cross-signal attacks, CRYPTOLENS v2 (`cryptolens_v2_nexus_abstain`) achieves strictly lower **Major Violation Rate (MVR)** than single-signal baselines (`c2pa_only`, `spatial_only`, `watermark_only`, `passive_forensic_only`) and unguided fusion (`simple_rule_based_fusion`, `calibrated_statistical_fusion`, `cryptolens_v1_reconcile`), while preserving `100%` of verified hard-binding and spatial-proof facts across benign historical conflicts.
2. **H2 (Benign Confounder & Post-Processing Robustness — Primary):** On authentic media subjected to benign transformations (JPEG recompression, cropping, social-media transcoding) with valid C2PA/Spatial references, CRYPTOLENS v2 maintains strictly lower **False Positive Rate (FPR)** on covered authentic decisions than passive-forensic or naive-rule fusion.
3. **H3 (Uncertainty-Aware Selective Prediction — Primary):** Enabling dependency-aware Belnap abstention yields strictly lower **Selective Risk** on covered non-abstained decisions than forced-decision baselines (`ablation_without_abstention`, `calibrated_statistical_fusion`) without concealing any established cryptographic, trust, or spatial violation (`P(ABSTAIN | hard_violation) = 0`).

---

## 2. Sample Size, Source-Cluster Independence, and Power Calculations

Computed via `experiments/hybrid-fusion/compute_m07_power.py` using normal-approximation two-proportion and paired McNemar variance under Holm-Bonferroni correction across 5 primary/key-secondary endpoints (`alpha_family = 0.05`, strictest Holm step `alpha = 0.01`, target power `>= 0.80`):

- **Minimum Independent Source Clusters per Evaluation Cohort:** `N >= 150` unique source images (e.g., distinct physical photographs/cameras or public dataset base images), never treating cropped/recompressed variants of one base asset as independent observations.
- **Recommended Expanded Cohort (`N = 200` source clusters):** Reduces clustered uncertainty further while remaining hardware-feasible on the local RTX 3050 / Ryzen 5600H testbed (~4 GB VRAM, CPU ONNX sequential unload).
- **Exact Calculated Power & Minimum Detectable Effects (MDE at `alpha = 0.01`, power `0.80`):**

| Cohort Design | Effective Independent Clusters ($n_{\text{eff}}$) | H1 MVR MDE ($\Delta$ from 0.05) | H2 FPR MDE ($\Delta$ from 0.15) | H3 Selective Risk MDE ($\Delta$ from 0.10) | Paired McNemar Power ($p_{01}=0.01, p_{10}=0.11$) |
|---|---:|---:|---:|---:|---:|
| **`N = 150` clusters** ($\text{DEFF}=1.0$) | 150 | **0.124** (12.4 pp) | **0.167** (16.7 pp) | **0.150** (15.0 pp) | **0.8419** (84.2%) |
| **`N = 200` clusters** ($\text{DEFF}=1.0$) | 200 | **0.103** (10.3 pp) | **0.142** (14.2 pp) | — | **0.9422** (94.2%) |
| **`N = 150` with sub-variants** ($\text{DEFF}=1.25$) | 120 | **0.144** (14.4 pp) | **0.189** (18.9 pp) | — | — |

- **Cluster Wilson 95% / 99% Precision:** At $N = 150$ and $p = 0.05$, half-width at $z = 1.645$ is `0.0293`.

### Strictly Required Cohort Strata (Disjoint From Mission 05/06 Calibration Data)
1. **Natural Photography Corpus (`>= 100` authentic camera sources):** Strictly separate from `datasets/forensics/` (`src_01..src_16`).
2. **Real Manipulation Benchmarks (subject to verified non-commercial license isolation):** CoCoGlide / Columbia / COVERAGE / CASIA subsets checked for zero perceptual/SHA-256 overlap against TruFor and SAFIRE training splits (`training-overlap risk != none` audited explicitly).
3. **Adversarial & Operational Degradation Suite:** JPEG Q=50/70/85, resize (0.5x, 1.5x, 1024px), blur/sharpen evasion, metadata stripping, C2PA broken hard-binding, revoked/expired certificates, failed parent ingredients, watermark transplantation, and malformed container fuzz mutations.
4. **Domain-Separated Negative Controls:** Procedural/rendered ISP synthetic camera scenes MUST be evaluated and reported in a dedicated **Synthetic Rendering Stratum** rather than pooled unlabelled with natural photographs (due to the observed `M06-T07` TruFor residual bias: natural auth mean `0.1315` vs procedural auth mean `0.8744`).

---

## 3. Frozen Models, Calibration Artifacts & Operating Thresholds

Zero hyperparameter tuning, threshold adjustment, or calibration refitting is permitted once Mission 07 held-out evaluation begins:

- **Policy Version:** `PolicyConfig(policy_version="1.0.0", mode="offline_strict", abstain_on_degraded_input=True, watermark_max_fpr=1e-3, passive_suspicion_threshold=0.61)`
- **Frozen Passive Calibration Lock:** [`experiments/forensics-benchmark/frozen_calibration_m06_v2.json`](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/frozen_calibration_m06_v2.json) (`config_sha256: sha256:2ad5adb8a1dbd11c0dfc9cb078074ef92fa367caed6487df1814a4ee61a28ee8`, selected strictly via LOO-Cluster-CV Brier `0.1952`: `logit_temperature` with `inv_temp=0.5`, `bias=-0.05`, paired with `reliability_shrunk_platt` reported transparently alongside uncalibrated baselines).
- **Watermark Resolution Policy (`TrustMark Q`):** Operating logit margin threshold frozen at `5.794` (`FPR <= 1e-3`), with `>= 768 px` inputs explicitly tagged as resolution-attenuated (`M06-T07` observed `0/4` detection at `1024x1024`, mean margin `4.659 < 5.794`).
- **Model SHA-256 Pinning:** All ONNX sessions must verify against [`models/model-lock.json`](file:///d:/Project/CRYPTOLENS/models/model-lock.json); TruFor runs under explicit `RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE` isolation, while open-source distribution paths evaluate SAFIRE + classical analyzers cleanly.

---

## 4. Abstention Denominator & Contradictory-Result Reporting Rules

1. **No Selective Filtering of Hard Violations:** Every metric MUST report:
   - Full-cohort MVR over **all N assets** (abstained + covered).
   - Coverage ($C = 1 - \text{Abstention Rate}$).
   - Selective Risk ($\text{Risk} \mid \text{Covered}$) strictly over the non-abstained denominator, **alongside** unconditional Full-Cohort Error and Abstention Breakdown by reason (`PASSIVE_ABSTAINED_OR_UNRELIABLE`, `DEPENDENCY_GRAPH_ANOMALY`, `UNRESOLVED_AMBIGUOUS_WATERMARK_IDENTIFIER`, `INSUFFICIENT_INDEPENDENT_EVIDENCE`).
2. **Pre-Specified Exclusion Rules (Recorded Prior to Running Inference):**
   - Only malformed containers intentionally injected into the parser-robustness split vs corrupted acquisition transfers failing SHA-256 ingestion verification are separated; zero samples may be excluded post-hoc because of poor detector performance.
3. **Primary Inferential Tests:**
   - Cluster-aware bootstrap (`B = 2,000`, resampled over `source_cluster_id`) for `95%` confidence intervals.
   - Paired cluster McNemar exact/asymptotic test across aligned predictions between `cryptolens_v2_nexus_abstain` and each comparator (`Holm-Bonferroni` family-wise control at `alpha = 0.05`).
4. **Honest Preservation of Negative Results:** Blur evasion on stripped media (`LOW_ANOMALY_NO_PROVENANCE`), passive false positives on procedural imagery, and `1024x1024` TrustMark logit attenuation MUST remain prominently reported in Mission 07 findings.
