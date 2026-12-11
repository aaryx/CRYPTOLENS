"""Reliability mapping and uncertainty-aware abstention for passive forensics (M05-T08)."""

from __future__ import annotations

from dataclasses import dataclass
import numpy as np

from .localization_states import (
    STATE_ANALYSIS_UNAVAILABLE,
    STATE_LOW_RELIABILITY_REGION,
    STATE_PASSIVE_FORENSIC_ANOMALY,
    STATE_PASSIVE_WITHIN_BASELINE,
    STATE_UNKNOWN_REGION,
)


@dataclass(frozen=True)
class ReliabilityEvaluation:
    reliability_map: np.ndarray
    state_map: np.ndarray
    has_learned_reliability: bool
    valid_coverage_fraction: float
    low_reliability_fraction: float
    unknown_fraction: float
    anomaly_fraction: float
    mean_reliability: float
    uncertainty_state: str
    should_abstain: bool


def _compute_signal_support_reliability(oriented_rgb: np.ndarray, patch: int = 16) -> np.ndarray:
    """Compute heuristic spatial reliability [0,1] from local intensity texture support (non-neural)."""
    gray = oriented_rgb.mean(axis=2).astype(np.float32)
    h, w = gray.shape
    rel = np.ones((h, w), dtype=np.float32)
    for y0 in range(0, h, patch):
        y1 = min(h, y0 + patch)
        for x0 in range(0, w, patch):
            x1 = min(w, x0 + patch)
            blk = gray[y0:y1, x0:x1]
            std = float(np.std(blk))
            mean_val = float(np.mean(blk))
            # Saturated white/black or perfectly flat patches carry weak passive forensic cue
            if std < 1.5 or mean_val <= 2.0 or mean_val >= 253.0:
                score = np.clip(std / 4.0, 0.05, 0.35)
            else:
                score = np.clip(0.5 + min(std, 20.0) / 40.0, 0.5, 0.95)
            rel[y0:y1, x0:x1] = np.float32(score)
    return rel


def evaluate_reliability_and_abstention(
    *,
    oriented_rgb: np.ndarray,
    anomaly_map: np.ndarray,
    learned_confidence: np.ndarray | None,
    image_raw_score: float,
    pixel_threshold: float = 0.5,
    min_pixel_reliability: float = 0.35,
    min_valid_coverage: float = 0.35,
    min_mean_reliability: float = 0.30,
    min_side_px: int = 48,
    calibrated_score: float | None = None,
    abstain_band: tuple[float, float] | None = None,
    unknown_mask: np.ndarray | None = None,
) -> ReliabilityEvaluation:
    """Gate pixel anomaly states by reliability and determine image-level selective abstention."""
    h, w = anomaly_map.shape
    has_learned = learned_confidence is not None
    signal_rel = _compute_signal_support_reliability(oriented_rgb)
    if learned_confidence is not None:
        rel_map = np.clip(learned_confidence.astype(np.float32), 0.0, 1.0)
    else:
        rel_map = signal_rel

    state_map = np.full((h, w), STATE_PASSIVE_WITHIN_BASELINE, dtype=np.uint8)
    low_rel_mask = rel_map < np.float32(min_pixel_reliability)
    state_map[low_rel_mask] = STATE_LOW_RELIABILITY_REGION

    valid_mask = ~low_rel_mask
    if unknown_mask is not None:
        u_mask = unknown_mask.astype(bool)
        state_map[u_mask] = STATE_UNKNOWN_REGION
        valid_mask = valid_mask & (~u_mask)

    anom_mask = valid_mask & (anomaly_map >= np.float32(pixel_threshold))
    state_map[anom_mask] = STATE_PASSIVE_FORENSIC_ANOMALY

    total_px = float(max(1, h * w))
    valid_cov = float(np.sum(valid_mask)) / total_px
    low_rel_frac = float(np.sum(state_map == STATE_LOW_RELIABILITY_REGION)) / total_px
    unknown_frac = float(np.sum(state_map == STATE_UNKNOWN_REGION)) / total_px
    anom_frac = float(np.sum(anom_mask)) / total_px
    mean_rel = float(np.mean(rel_map))

    # Selective abstention logic (never hides genuine localized high-reliability anomaly unless coverage collapses)
    should_abstain = False
    uncertainty_state = "CONFIDENT_IN_DOMAIN"
    if min(h, w) < min_side_px:
        should_abstain = True
        uncertainty_state = "ABSTAIN_SMALL_IMAGE"
    elif unknown_frac > 0.65:
        should_abstain = True
        uncertainty_state = "ABSTAIN_TRANSPARENCY_ALPHA"
    elif valid_cov < min_valid_coverage or mean_rel < min_mean_reliability:
        should_abstain = True
        uncertainty_state = "ABSTAIN_LOW_RELIABILITY"
    elif abstain_band is not None:
        score_to_check = calibrated_score if calibrated_score is not None else image_raw_score
        lo, hi = abstain_band
        if lo <= score_to_check <= hi:
            should_abstain = True
            uncertainty_state = "ABSTAIN_LOW_RELIABILITY"

    return ReliabilityEvaluation(
        reliability_map=rel_map,
        state_map=state_map,
        has_learned_reliability=has_learned,
        valid_coverage_fraction=valid_cov,
        low_reliability_fraction=low_rel_frac,
        unknown_fraction=unknown_frac,
        anomaly_fraction=anom_frac,
        mean_reliability=mean_rel,
        uncertainty_state=uncertainty_state,
        should_abstain=should_abstain,
    )
