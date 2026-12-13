# Temporal Forensics Methodology & Benign Confounders (`M09-T11`–`T13`)

**Module:** [`src/cryptolens_ref/video/temporal_forensics.py`](../../src/cryptolens_ref/video/temporal_forensics.py)  

## 1. Detection Signals
1. **Exact & Perceptual Frame Duplicates:** Exact RGB SHA-256 match + 64-bit `dHash` (`ham <= 2`, low pixel MAE) surfacing repeated frame holds alongside benign causes (`CFR_DUPLICATION_PAD`, `FREEZE_FRAME_HOLD`, `LOW_MOTION_RECORDING`).
2. **Timestamp Cadence Shifts:** Flags relative `PTS` step deviations (`rel_pts_err > 0.35` from median step) alongside benign `VFR_CADENCE_SHIFT` / `CAMERA_EXPOSURE_DROP`.
3. **Visual & Forensic Residual Discontinuity:** Luminance Jensen-Shannon Divergence (`jsd >= 0.22`), high-frequency Laplacian noise ratio / 8x8 blockiness jump, and Farneback optical flow MAD z-score (`>= 3.0`) excluding normal scene cuts.

## 2. Segment Aggregation & Boundary Uncertainty
- Merges adjacent anomalies (`<= max(2.5*med_step, 250ms)`) AND pairs short entry/exit splice boundary transitions (`<= 950ms` apart) so inserted sub-clips localize as single intervals without false-positive explosion on smooth exposure fades (`dev` calibration confirmed `tIoU` jumped from `0.172 -> 0.617`).
- Every `TemporalCandidateSegment` exports explicit `boundary_uncertainty_us`, `sampling_density_fps`, `benign_alternatives`, and `confidence_limitations`.
