# Spatiotemporal Localization & Frame Stability (`M09-T14`, `M09-T16`)

**Module:** [`src/cryptolens_ref/video/spatiotemporal.py`](../../src/cryptolens_ref/video/spatiotemporal.py)  

## 1. Frame-Aligned Spatial Localization
- Every sampled decoded frame runs through oriented frame analysis (`classical_ela_noise_v1` combining Error Level Analysis and Haar noise residuals, with optional research-only `TruFor` strictly gated behind `allow_research_models=True`).
- Heatmaps resize accurately to the explicitly oriented frame geometry `(width, height, rotation_applied_deg)` and export compact bounded Run-Length Encoded (`binary_mask_rle`) masks without materializing multi-hundred-MB uncompressed float stacks.

## 2. Cross-Frame Stability Without Smoothing Away Brief Splices
- Computes adjacent binary-mask IoU (`mean_mask_iou`, `min_mask_iou`), `score_volatility_std`, and `transient_spike_frames` diagnostics *strictly for observability*.
- **Critical Design Rule:** Does **not** temporal-smooth or suppress 1–2 frame high-score peaks; `test_spatiotemporal_localization_preserves_short_splice_and_validates_schema` verifies 2-frame spatial splices remain cleanly preserved.
