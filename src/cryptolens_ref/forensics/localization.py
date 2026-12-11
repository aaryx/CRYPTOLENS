"""Passive pixel-level tamper localization engine and state-coded visualization (M05-T08)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import io
from typing import Any

import numpy as np
from PIL import Image

from .backend import RawLearnedForensicOutputs
from .localization_states import (
    STATE_ANALYSIS_UNAVAILABLE,
    STATE_ID_TO_NAME,
    STATE_LOW_RELIABILITY_REGION,
    STATE_PASSIVE_FORENSIC_ANOMALY,
    STATE_PASSIVE_WITHIN_BASELINE,
    STATE_UNKNOWN_REGION,
)
from .preprocessing import CanonicalForensicImage
from .reliability import evaluate_reliability_and_abstention


@dataclass(frozen=True)
class LocalizationPolicyConfig:
    image_threshold: float = 0.50
    pixel_threshold: float = 0.50
    min_pixel_reliability: float = 0.35
    min_valid_coverage: float = 0.35
    min_mean_reliability: float = 0.30
    min_side_px: int = 48
    min_region_area: int = 16
    abstain_band: tuple[float, float] | None = None
    calibrated: bool = False
    calibration_method: str | None = None
    platt_coef: float | None = None
    platt_intercept: float | None = None
    ece: float | None = None
    empirical_fpr: float | None = None

    def calibrate_score(self, raw_score: float) -> float:
        if self.calibrated and self.platt_coef is not None and self.platt_intercept is not None:
            z = float(self.platt_coef) * float(raw_score) + float(self.platt_intercept)
            if z >= 0:
                return float(1.0 / (1.0 + np.exp(-z)))
            ez = float(np.exp(z))
            return float(ez / (1.0 + ez))
        return float(np.clip(raw_score, 0.0, 1.0))


@dataclass(frozen=True)
class LocalizedRegion:
    region_id: str
    state: str
    bbox_xyxy: tuple[int, int, int, int]
    pixel_area: int
    area_fraction: float
    mean_anomaly: float | None
    mean_reliability: float | None
    peak_anomaly: float | None


@dataclass(frozen=True)
class PassiveLocalizationResult:
    asset_sha256: str
    model_id: str
    model_version: str
    distribution_tier: str
    exif_orientation: int
    oriented_shape: tuple[int, int]
    native_output_shape: tuple[int, int]
    upsampled_for_alignment: bool
    status: str
    failure_reason: str | None
    raw_score: float | None
    calibrated_score: float | None
    threshold_applied: float | None
    calibrated: bool
    calibration_method: str | None
    ece: float | None
    empirical_fpr: float | None
    uncertainty_state: str
    decision_label: str
    state_map: np.ndarray
    anomaly_map: np.ndarray | None
    reliability_map: np.ndarray | None
    has_learned_reliability: bool
    spatial_summary: dict[str, Any]
    regions: tuple[LocalizedRegion, ...]
    artifact_hashes: dict[str, str]
    limitations: tuple[str, ...]


def _extract_connected_regions(
    state_map: np.ndarray,
    anomaly_map: np.ndarray,
    reliability_map: np.ndarray,
    *,
    target_state: int,
    state_label: str,
    min_area: int,
    max_regions: int = 32,
) -> list[LocalizedRegion]:
    mask = state_map == target_state
    h, w = state_map.shape
    total_px = float(max(1, h * w))
    visited = np.zeros_like(mask, dtype=bool)
    ys, xs = np.nonzero(mask)
    regions: list[LocalizedRegion] = []

    for sy, sx in zip(ys.tolist(), xs.tolist()):
        if visited[sy, sx]:
            continue
        q: deque[tuple[int, int]] = deque([(sy, sx)])
        visited[sy, sx] = True
        pixels_y: list[int] = []
        pixels_x: list[int] = []
        while q:
            cy, cx = q.popleft()
            pixels_y.append(cy)
            pixels_x.append(cx)
            for dy, dx in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                ny, nx = cy + dy, cx + dx
                if 0 <= ny < h and 0 <= nx < w and not visited[ny, nx] and mask[ny, nx]:
                    visited[ny, nx] = True
                    q.append((ny, nx))
        area = len(pixels_y)
        if area < min_area:
            continue
        py = np.asarray(pixels_y, dtype=np.int32)
        px = np.asarray(pixels_x, dtype=np.int32)
        x0, x1 = int(px.min()), int(px.max()) + 1
        y0, y1 = int(py.min()), int(py.max()) + 1
        anom_vals = anomaly_map[py, px]
        rel_vals = reliability_map[py, px]
        regions.append(
            LocalizedRegion(
                region_id=f"{state_label.lower()}_{len(regions) + 1}",
                state=state_label,
                bbox_xyxy=(x0, y0, x1, y1),
                pixel_area=area,
                area_fraction=area / total_px,
                mean_anomaly=float(np.mean(anom_vals)),
                mean_reliability=float(np.mean(rel_vals)),
                peak_anomaly=float(np.max(anom_vals)),
            )
        )

    regions.sort(key=lambda r: r.pixel_area, reverse=True)
    return regions[:max_regions]


def analyze_passive_localization(
    canon: CanonicalForensicImage,
    raw_out: RawLearnedForensicOutputs,
    cfg: LocalizationPolicyConfig | None = None,
    *,
    unknown_mask: np.ndarray | None = None,
) -> PassiveLocalizationResult:
    """Produce calibrated passive tamper localization result with explicit reliability and failure semantics."""
    policy = cfg or LocalizationPolicyConfig()
    h_o, w_o = canon.oriented_shape

    if raw_out.image_raw_score is None:
        state_map = np.full((h_o, w_o), STATE_ANALYSIS_UNAVAILABLE, dtype=np.uint8)
        return PassiveLocalizationResult(
            asset_sha256=canon.asset_sha256,
            model_id=raw_out.model_id,
            model_version=raw_out.model_version,
            distribution_tier=raw_out.distribution_tier,
            exif_orientation=canon.exif_orientation,
            oriented_shape=(h_o, w_o),
            native_output_shape=raw_out.native_output_shape,
            upsampled_for_alignment=raw_out.upsampled_for_alignment,
            status="ANALYSIS_FAILED",
            failure_reason="Model returned missing scalar detection score.",
            raw_score=None,
            calibrated_score=None,
            threshold_applied=policy.image_threshold,
            calibrated=policy.calibrated,
            calibration_method=policy.calibration_method,
            ece=policy.ece,
            empirical_fpr=policy.empirical_fpr,
            uncertainty_state="ABSTAIN_FAILURE_OR_UNSUPPORTED",
            decision_label="FAILED",
            state_map=state_map,
            anomaly_map=None,
            reliability_map=None,
            has_learned_reliability=raw_out.has_learned_reliability,
            spatial_summary={
                "valid_coverage_fraction": 0.0,
                "low_reliability_fraction": 0.0,
                "unknown_fraction": 1.0,
                "anomaly_fraction": 0.0,
                "mean_reliability": None,
                "max_pixel_anomaly": None,
                "pixel_threshold": policy.pixel_threshold,
                "state_legend": {str(k): v for k, v in STATE_ID_TO_NAME.items()},
            },
            regions=(),
            artifact_hashes=dict(raw_out.artifact_hashes),
            limitations=("Passive inference failed to yield valid anomaly prediction.",),
        )

    cal_score = policy.calibrate_score(raw_out.image_raw_score)
    rel_eval = evaluate_reliability_and_abstention(
        oriented_rgb=canon.oriented_rgb,
        anomaly_map=raw_out.anomaly_map,
        learned_confidence=raw_out.reliability_map,
        image_raw_score=raw_out.image_raw_score,
        pixel_threshold=policy.pixel_threshold,
        min_pixel_reliability=policy.min_pixel_reliability,
        min_valid_coverage=policy.min_valid_coverage,
        min_mean_reliability=policy.min_mean_reliability,
        min_side_px=policy.min_side_px,
        calibrated_score=cal_score,
        abstain_band=policy.abstain_band,
        unknown_mask=unknown_mask,
    )

    regions: list[LocalizedRegion] = []
    regions.extend(
        _extract_connected_regions(
            rel_eval.state_map,
            raw_out.anomaly_map,
            rel_eval.reliability_map,
            target_state=STATE_PASSIVE_FORENSIC_ANOMALY,
            state_label="PASSIVE_FORENSIC_ANOMALY",
            min_area=policy.min_region_area,
        )
    )
    regions.extend(
        _extract_connected_regions(
            rel_eval.state_map,
            raw_out.anomaly_map,
            rel_eval.reliability_map,
            target_state=STATE_LOW_RELIABILITY_REGION,
            state_label="LOW_RELIABILITY_REGION",
            min_area=policy.min_region_area,
        )
    )
    if unknown_mask is not None:
        regions.extend(
            _extract_connected_regions(
                rel_eval.state_map,
                raw_out.anomaly_map,
                rel_eval.reliability_map,
                target_state=STATE_UNKNOWN_REGION,
                state_label="UNKNOWN_REGION",
                min_area=policy.min_region_area,
            )
        )

    if rel_eval.should_abstain:
        status = "INDETERMINATE_ABSTAINED"
        decision = "ABSTAIN"
    elif cal_score >= policy.image_threshold or rel_eval.anomaly_fraction >= 0.005:
        status = "PASSIVE_ANOMALY_OBSERVED"
        decision = "PASSIVE_ANOMALY_FLAGGED"
    else:
        status = "PASSIVE_NO_ELEVATED_ANOMALY"
        decision = "PASSIVE_WITHIN_BASELINE"

    lims = list(canon.warnings)
    lims.append(
        "Passive forensic outputs reflect statistical pattern anomalies only and are neither cryptographic proof nor certainty of benign origin."
    )
    if not raw_out.has_learned_reliability:
        lims.append("Model lacks a learned pixel-reliability head; local reliability uses heuristic texture-support gating.")
    if raw_out.upsampled_for_alignment:
        lims.append(
            f"Map resampled from native grid {raw_out.native_output_shape} to viewer-oriented coordinates {(h_o, w_o)}."
        )

    return PassiveLocalizationResult(
        asset_sha256=canon.asset_sha256,
        model_id=raw_out.model_id,
        model_version=raw_out.model_version,
        distribution_tier=raw_out.distribution_tier,
        exif_orientation=canon.exif_orientation,
        oriented_shape=(h_o, w_o),
        native_output_shape=raw_out.native_output_shape,
        upsampled_for_alignment=raw_out.upsampled_for_alignment,
        status=status,
        failure_reason=None,
        raw_score=float(np.clip(raw_out.image_raw_score, 0.0, 1.0)),
        calibrated_score=float(np.clip(cal_score, 0.0, 1.0)),
        threshold_applied=float(policy.image_threshold),
        calibrated=policy.calibrated,
        calibration_method=policy.calibration_method,
        ece=policy.ece,
        empirical_fpr=policy.empirical_fpr,
        uncertainty_state=rel_eval.uncertainty_state,
        decision_label=decision,
        state_map=rel_eval.state_map,
        anomaly_map=raw_out.anomaly_map,
        reliability_map=rel_eval.reliability_map,
        has_learned_reliability=raw_out.has_learned_reliability,
        spatial_summary={
            "valid_coverage_fraction": rel_eval.valid_coverage_fraction,
            "low_reliability_fraction": rel_eval.low_reliability_fraction,
            "unknown_fraction": rel_eval.unknown_fraction,
            "anomaly_fraction": rel_eval.anomaly_fraction,
            "mean_reliability": rel_eval.mean_reliability,
            "max_pixel_anomaly": float(np.max(raw_out.anomaly_map)),
            "pixel_threshold": policy.pixel_threshold,
            "state_legend": {str(k): v for k, v in STATE_ID_TO_NAME.items()},
        },
        regions=tuple(regions),
        artifact_hashes=dict(raw_out.artifact_hashes),
        limitations=tuple(lims),
    )


def build_failure_localization_result(
    *,
    asset_sha256: str,
    model_id: str,
    model_version: str,
    distribution_tier: str,
    status: str,
    failure_reason: str,
    oriented_shape: tuple[int, int] = (1, 1),
    exif_orientation: int = 1,
) -> PassiveLocalizationResult:
    """Construct an explicit ANALYSIS_FAILED or UNSUPPORTED_ASSET result without inventing zero anomalies."""
    assert status in ("ANALYSIS_FAILED", "UNSUPPORTED_ASSET")
    state_map = np.full(oriented_shape, STATE_ANALYSIS_UNAVAILABLE, dtype=np.uint8)
    return PassiveLocalizationResult(
        asset_sha256=asset_sha256,
        model_id=model_id,
        model_version=model_version,
        distribution_tier=distribution_tier,
        exif_orientation=exif_orientation,
        oriented_shape=oriented_shape,
        native_output_shape=(0, 0),
        upsampled_for_alignment=False,
        status=status,
        failure_reason=failure_reason,
        raw_score=None,
        calibrated_score=None,
        threshold_applied=None,
        calibrated=False,
        calibration_method=None,
        ece=None,
        empirical_fpr=None,
        uncertainty_state="ABSTAIN_FAILURE_OR_UNSUPPORTED",
        decision_label="UNSUPPORTED" if status == "UNSUPPORTED_ASSET" else "FAILED",
        state_map=state_map,
        anomaly_map=None,
        reliability_map=None,
        has_learned_reliability=False,
        spatial_summary={
            "valid_coverage_fraction": 0.0,
            "low_reliability_fraction": 0.0,
            "unknown_fraction": 1.0,
            "anomaly_fraction": 0.0,
            "mean_reliability": None,
            "max_pixel_anomaly": None,
            "pixel_threshold": None,
            "state_legend": {str(k): v for k, v in STATE_ID_TO_NAME.items()},
        },
        regions=(),
        artifact_hashes={},
        limitations=(failure_reason,),
    )


def paint_state_overlay(oriented_rgb: np.ndarray, state_map: np.ndarray, alpha: float = 0.55) -> bytes:
    """Render state-coded visual PNG overlay; never paints baseline green or unknown areas as authentic."""
    base = oriented_rgb.astype(np.float32)
    # Distinct color tints per discrete state: never pure green (0,255,0) anywhere
    palette = {
        STATE_PASSIVE_WITHIN_BASELINE: np.array([100.0, 116.0, 139.0], dtype=np.float32),  # slate dim
        STATE_LOW_RELIABILITY_REGION: np.array([245.0, 158.0, 11.0], dtype=np.float32),    # amber
        STATE_PASSIVE_FORENSIC_ANOMALY: np.array([239.0, 68.0, 68.0], dtype=np.float32),   # crimson
        STATE_UNKNOWN_REGION: np.array([107.0, 114.0, 128.0], dtype=np.float32),           # neutral gray
        STATE_ANALYSIS_UNAVAILABLE: np.array([75.0, 85.0, 99.0], dtype=np.float32),        # dark gray
    }
    out = base.copy()
    for state_id, color in palette.items():
        mask = state_map == state_id
        if not np.any(mask):
            continue
        blend = 0.15 if state_id == STATE_PASSIVE_WITHIN_BASELINE else alpha
        out[mask] = base[mask] * (1.0 - blend) + color * blend
    out_u8 = np.clip(np.round(out), 0, 255).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(out_u8, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()
