# Mission 09 Preregistered Video Benchmark Protocol (`CHRONOS`)

**Version:** `cryptolens.video_preregistration.v1`  
**Status:** Locked **before** any confirmatory corpus evaluation  

## 1. Corpus Design & Split Hygiene (`M09-T22`, `M09-T24`)
- **Dev split:** `N = 6` procedural panning clusters (`dev_proc_01`–`dev_proc_06`), `8` variants each (`48` clips). Used strictly for software validation and parameter confirmation.
- **Confirmatory split:** `N = 16` distinct natural/scientific public-domain `skimage.data` source clusters (`astronaut`, `brick`, `camera`, `cat`, `cell`, `clock`, `coffee`, `coins`, `grass`, `gravel`, `horse`, `hubble_deep_field`, `immunohistochemistry`, `moon`, `retina`, `rocket`), `12` variants each (`192` clips). Strictly disjoint from `dev`.
- **Unit of Analysis:** Source cluster (`N = 16`), aggregating cluster-level rates first to prevent derivative pseudo-replication inflating confidence intervals.

## 2. Research Questions (`RQ1`–`RQ4`)
- **RQ1 (Cryptographic & Semantic Safety):** Compare `CRYPTOLENS_CHRONOS` (`scene_aware`, budget=12) against `Baseline_MissingAsFake` (flags absent C2PA as tampered) and `Baseline_C2paBlindTrust` (treats valid C2PA signature as proof of clean visual authenticity even under injected visual splice `VCF-01`) on source-clustered Major Violation Rate (`MVR`), paired exact Wilcoxon signed-rank tests with Holm-Bonferroni adjustment (`m = 4`, base `alpha = 0.05`).
- **RQ2 (Adaptive vs Uniform vs Keyframe Sampling):** Under equal 12-frame budget on 36-frame clips (`33.3%` budget), compare `scene_aware`, `uniform`, and `keyframe` on attack segment detection recall and temporal IoU (`tIoU`).
- **RQ3 (Benign Confounders vs Genuine Edits):** Quantify false-anomaly rates and human-review behavior on `benign_crf28_recompress`, `benign_exposure_fade`, and `benign_static_hold`, verifying that qualitative warnings/benign explanations accompany statistical discontinuities.
- **RQ4 (Hardware, Latency & Watermark Compression Envelope):** Measure decode latency, per-frame localization latency, E2E latency, Peak Working Set RAM, cancellation response, H.264 CRF 18/23/28/35 TrustMark Q BER/survival, and Chrome WebCodecs/WASM timing across `5s`, `10s`, and `30s` at `480p`, `720p`, and `1080p`.

## 3. Non-Manipulation Commitment
Null, modest, or confounder-sensitive outcomes are preserved directly without post-hoc threshold tuning on confirmatory assets.
