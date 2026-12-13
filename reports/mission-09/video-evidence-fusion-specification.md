# Video Evidence Fusion & Conflict Reconciliation Specification (`M09-T18`, `M09-T19`)

**Schema:** [`schemas/video-verification-report.v1.schema.json`](../../schemas/video-verification-report.v1.schema.json) (`Draft 2020-12`)  
**Engine:** [`src/cryptolens_ref/video/fusion_video.py`](../../src/cryptolens_ref/video/fusion_video.py)  

## 1. Non-Averaging Qualitative Decision Rules
- **Unconditional Invariants Enforced by Schema:**
  - `"calibrated_video_score": null` (explicitly rejects uncalibrated numerical score synthesis)
  - `"skipped_stages_imply_authenticity": false`
  - `"unsampled_regions_status": "UNKNOWN_UNSAMPLED"`
- **Decision States (`primary_decision`):**
  - `INVALID_PROVENANCE_BMFF_MISMATCH`: Manifest present & BMFF hard binding invalid/missing (crypto dominates).
  - `UNTRUSTED_PROVENANCE`: Manifest present but signature invalid or chain fails offline PKI trust policy.
  - `VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY`: Valid C2PA BMFF binding alongside high statistical visual/temporal discontinuity (`VCF-01` raised).
  - `VERIFIED_PROVENANCE_CLEAN`: Valid offline C2PA BMFF binding & no high non-static visual anomaly (`uncertainty=MODERATE_PARTIAL_SAMPLING` unless `frame_coverage_ratio >= 0.99`).
  - `ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY`: Missing C2PA (`Rule 7` respected) + statistical discontinuities flagged (`requires_human_review=True`).
  - `ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE`: Missing C2PA & clean smooth visual stats -> **explicitly abstains** (`abstained=True`).
  - `UNSUPPORTED_OR_MALFORMED_MEDIA` / `ABSTAIN_RESOURCE_OR_DECODER_LIMITED`: Bounded failures cleanly isolated before pixel decode.

## 2. Explicit Video Conflict Rules (`VCF-01`–`VCF-05`)
- `VCF-01_VALID_PROVENANCE_SUSPICIOUS_VISUAL`: Verified in unit & dev suites on signed footage containing an injected visual splice.
- `VCF-02_BROKEN_BMFF_BINDING_CLEAN_VISUAL`: Verified on signed clean panning footage with trailing `mdat` byte mutation.
- `VCF-04_CONFLICTING_FRAME_WATERMARKS` / `VCF-04_WATERMARK_UNAVAILABLE`: Flags multi-locator frame transplantation or offline weight absence.
- `VCF-05_RESOURCE_LIMITED_PARTIAL_COVERAGE`: Always emitted whenever `frame_coverage_ratio < 0.999`.
