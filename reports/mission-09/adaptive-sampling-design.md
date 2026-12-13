# Adaptive Sampling & Explicit Unsampled Region Accounting (`M09-T10`)

**Module:** [`src/cryptolens_ref/video/sampling.py`](../../src/cryptolens_ref/video/sampling.py)  

## 1. Sampling Modes
- `uniform`: Deterministic evenly spaced frame indices across the clip duration.
- `keyframe`: Prioritizes BMFF `stss` sync keyframe indices first, filling remaining budget uniformly.
- `scene_aware`: Performs fast low-resolution histogram L1 pass, reserving half the budget for uniform structural coverage and allocating remaining slots to top visual transition peaks and immediate `(idx-1, idx, idx+1)` neighbors.
- `dense_bounded`: Evaluates every contiguous frame up to `min(total_frames, budget, max_frames_to_decode)`.

## 2. Epistemic Honesty for Unsampled Intervals
- Any continuous frame gap `gap_frames > 0` before the first sample, between sparse samples, or after the final sample emits an explicit `UnsampledInterval` carrying `status = "UNKNOWN_UNSAMPLED"`.
- Verified across all 4 strategies in [`tests/test_m09_decoder_sampling_forensics.py`](../../tests/test_m09_decoder_sampling_forensics.py). Unsampled windows are never reported as verified clean.
