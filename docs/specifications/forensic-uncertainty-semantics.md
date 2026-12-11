# Forensic Uncertainty and Pixel-State Semantics Specification

**Version:** `1.0.0` (`M05-T08`, `M05-T09`)  
**Scope:** Passive forensic anomaly localization (`PASSIVE_FORENSIC_PREDICTION`) and visual/machine state separation.

---

## 1. Fundamental Epistemic Rule (Rule 8)

> **A forensic heatmap is NOT cryptographic proof of manipulation, and absence of a forensic anomaly is NOT proof of authenticity.**

Passive models infer statistical consistency signals (camera Noiseprint++ residuals, JPEG DCT artifacts, attention/transformer edge discrepancies). Every output record and rendered map in CRYPTOLENS enforces strict separation between:

1. **`CRYPTOGRAPHIC_REFERENCE_MISMATCH`** (`SPATIAL_INTEGRITY_PROOF` ONLY): Proven byte/pixel difference against an authenticated Merkle commitment tree (`M03`). **NEVER** emitted by any passive forensic model!
2. **`PASSIVE_FORENSIC_ANOMALY`** (State ID `2`): Passive detector anomaly exceeds the calibrated frozen pixel threshold AND pixel reliability meets the frozen reliability floor (`rel >= reliability_floor`).
3. **`LOW_RELIABILITY_REGION`** (State ID `1`): Model or analyzer indicates suppressed confidence (`rel < reliability_floor` from `TruFor.confidence_logits`, or uniform saturation / zero variance / extreme dark-flat patch). These pixels MUST NOT be rendered or counted as "verified authentic".
4. **`PASSIVE_WITHIN_BASELINE`** (State ID `0`): Valid analyzed pixels whose anomaly score falls below threshold AND reliability meets `reliability_floor`. Strictly means *no passive anomaly detected within model sensitivity*, NOT *authentic*.
5. **`UNKNOWN_REGION`** (State ID `3`): Pixels outside analyzed bounds, padded/excluded transparent regions (`alpha == 0`), or unanalyzed image areas after an incomplete/partial check.
6. **`ANALYSIS_UNAVAILABLE`** (State ID `4` / Status `ANALYSIS_FAILED` or `UNSUPPORTED_ASSET`): Model missing, digest mismatch, OOM, resource limit exceeded, or non-finite (`NaN`/`Inf`) tensor output.

---

## 2. State Code Legend (Discrete PNG Overlay Palette & JSON Mapping)

When generating human-inspectable discrete state-coded PNG overlays (`paint_state_overlay`):

| Code | State Identifier | RGBA Tint | Meaning |
|---|---|---|---|
| `0` | `PASSIVE_WITHIN_BASELINE` | Neutral slate / dim background | Analyzed with acceptable reliability; score < pixel_threshold |
| `1` | `LOW_RELIABILITY_REGION` | Amber / `#F59E0B` | Insufficient model confidence/variance; abstained locally |
| `2` | `PASSIVE_FORENSIC_ANOMALY` | Crimson / `#EF4444` | Elevated passive statistical anomaly (non-cryptographic) |
| `3` | `UNKNOWN_REGION` | Striped Gray / `#6B7280` | Excluded (e.g., alpha=0) or unanalyzed area |
| `4` | `ANALYSIS_UNAVAILABLE` | Violet-Slate / `#4B5563` | Failed or unsupported check; never colored green |

**Visual Prohibition:** State `0` (`PASSIVE_WITHIN_BASELINE`) MUST NEVER be painted bright green as `"AUTHENTIC"`, and State `3`/`4` (`UNKNOWN_REGION` / `ANALYSIS_UNAVAILABLE`) MUST NEVER be rendered as zero anomaly!

---

## 3. Reliability Fusion Semantics (`M05-T08`)

- **TruFor (`trufor-research-v1`)**: Provides an authentic learned per-pixel confidence map `conf = sigmoid(confidence_logits)`. Regions where `conf < min_pixel_reliability` (frozen on calibration split) transition from binary anomaly/baseline classification to `LOW_RELIABILITY_REGION`, lowering `valid_coverage_fraction`.
- **SAFIRE (`safire-encoder-v1` + `safire-decoder-v1`)** & **Classical Baselines**: Have no learned aleatoric confidence head (`has_learned_reliability = False`). Local reliability defaults to deterministic **heuristic signal-support checks** (local patch std > floor so dead/uniform saturated regions are marked `LOW_RELIABILITY_REGION` rather than false-zero certainty, plus valid format assumptions). `calibration_info.model_has_confidence_head` records explicitly whether reliability came from a learned neural head vs signal-support guard.

---

## 4. Abstention Triggers (`image_level.uncertainty_state`)

Image-level `status = "INDETERMINATE_ABSTAINED"` (`decision_label = "ABSTAIN"`) is triggered deterministically when any of the following frozen criteria hold:
1. **`ABSTAIN_LOW_RELIABILITY`**: `valid_coverage_fraction < min_valid_coverage` or `mean_reliability < min_mean_reliability` (and no overwhelming localized high-reliability anomaly overrides total image abstention under calibrated rule).
2. **`ABSTAIN_SMALL_IMAGE`**: `min(H_o, W_o) < min_side_px` (e.g. `< 64 px` for CNN/ViT statistical context).
3. **`ABSTAIN_TRANSPARENCY_ALPHA`**: `had_alpha` with `transparent_fraction > max_transparent_fraction` where majority of visible canvas lacks real camera signal.
4. **Margin Uncertainty Band (Selective Prediction)**: When `calibrated_score` falls inside the frozen rejection band `[tau_low, tau_high]` where empirical calibration error / risk-coverage operating point cannot separate authentic vs manipulated at the frozen operating risk target, `decision_label` becomes `"ABSTAIN"` while still reporting raw/calibrated continuous scores and uncertainty bounds transparently.
