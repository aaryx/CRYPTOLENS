# CRYPTOLENS — Mission 12 Pre-Registered Final Evaluation Protocol (`M12-T07`)

- **Frozen Spec File:** [`research/methodology/mission-12-external-protocol.json`](../../research/methodology/mission-12-external-protocol.json)
- **Frozen Timestamp (UTC):** `2026-12-15T06:20:00Z` *(frozen strictly BEFORE Mission 12 external dataset downloading or inference)*
- **Zero-Tuning Lock:** Reuses M07/M09 frozen parameters (`passive_suspicion_threshold = 0.61`, `pixel_threshold = 0.50`, `trustmark_logit_threshold = 5.794`, `calibration_sha256: c1af751d...`) with **zero** post-hoc threshold tuning on external outputs.

## 1. Prespecified External Validation Tracks

1. **Track E1 — External C2PA Interoperability (`M12-T12`):** Evaluate CRYPTOLENS (`cryptolens` CLI + Python verifier) on all **40** official `contentauth/c2pa-rs/sdk/tests/fixtures` assets (`34` images + `6` MP4s), checking valid vs untrusted vs broken signature vs unsupported container vs size-limit behavior under `offline_strict`.
2. **Track E2 — External Third-Party Image Manipulation Localization (`M12-T16`, `nebula/CocoGlide`):** Fetch **`60` source-disjoint real/fake image pairs (`120` images + binary masks)** from the public MS-COCO val2017 GLIDE-inpainted `CocoGlide` test set (`TruFor` CVPR 2023 test split; external to CRYPTOLENS development splits though co-designed with `TruFor`). Run all `60` pairs (`120` images) through `TruFor ONNX` (`RESEARCH-ONLY`) and `classical_ela_noise_v1` (`Apache-2.0/MIT`). The frozen spec originally budgeted the first `20` pairs (`40` images) for `SAFIRE ONNX` (`CC-BY-4.0`); due to `~18.51 s/image` CPU runtime, execution evaluated **`15` pairs (`30` total images: `15` fake + `15` real)** while preserving the locked protocol JSON unchanged.
3. **Track E3 — External Genuine Moving Natural Camera Videos (`M12-T17`):** Acquire **`12` genuine moving CC0 natural videos** (`Category:Videos from Pixabay` on Wikimedia Commons, live camera/physical motion — never single-image synthetic pans), deterministically transcode to bounded `<=640x360 @ 24fps` `~5s` H.264 MP4s (`no-GPL` local `ffmpeg`), and construct **`72` real-motion H.264 test videos** (`6` variants/cluster) comparing `scene_aware` vs `uniform` at `B=12` frames plus real-motion benign confounder FPR vs MVR.
4. **Track E4 — Multi-Image Watermark Resilience & Empirical Negative Control (`M12-T15`):** Evaluate TrustMark Q end-to-end across **`30` source-disjoint CC0 images** × `7` attack regimes (`210` embedded evaluations) paired with **`30` unwatermarked negative controls** to empirically verify FPR and resolution/crop degradation rates.

## 2. Prespecified Secondary & Statistical Analyses (`M12-T13`–`T22`)
- **Matched-Coverage Hybrid Analysis:** Evaluate all M07 baselines vs `cryptolens_v2_nexus_abstain` at matched `92.65%` coverage and full-cohort denominator (`N=170` clusters).
- **Cluster Bootstrap (`B = 2,000`) & Holm–Bonferroni ($\alpha = 0.05$):** Compute cluster-aware CIs and multiplicity-adjusted $p$-values without pooling synthetic/procedural controls into natural photography totals.
