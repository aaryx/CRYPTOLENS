"""Typed data contracts & shared validation helpers for CRYPTOLENS Classical Forensics (`M05-T05`)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from PIL import Image

MAX_CLASSICAL_PIXELS = 24_000_000
MIN_CLASSICAL_DIM = 32


@dataclass(frozen=True)
class ClassicalForensicResult:
    """Single classical signal output; never claims cryptographic proof."""

    algorithm: str
    algorithm_version: str
    status: str  # OK | UNSUPPORTED | ANALYSIS_FAILED
    supported_formats: tuple[str, ...]
    required_assumptions: tuple[str, ...]
    expected_failure_modes: tuple[str, ...]
    operational_limits: tuple[str, ...]
    anomaly_map: np.ndarray  # float32 [H, W] in [0, 1]
    reliability_map: np.ndarray  # float32 [H, W] in [0, 1]
    summary_metrics: dict[str, Any]
    benign_confounder_warnings: tuple[str, ...]
    non_cryptographic_disclaimer: str
    failure_reason: str | None = None


def check_image_bounds(
    image: Image.Image,
    *,
    min_dim: int = MIN_CLASSICAL_DIM,
    max_pixels: int = MAX_CLASSICAL_PIXELS,
) -> tuple[int, int] | str:
    if not isinstance(image, Image.Image):
        return "ANALYSIS_FAILED: Expected PIL.Image.Image"
    w, h = image.size
    if w <= 0 or h <= 0:
        return "ANALYSIS_FAILED: Non-positive image dimensions"
    if min(w, h) < min_dim:
        return f"UNSUPPORTED: Image {w}x{h} below min_dimension={min_dim}"
    if w * h > max_pixels:
        return f"UNSUPPORTED: Image {w}x{h} exceeds max_pixels={max_pixels}"
    return w, h


def empty_unsupported_result(
    *,
    algorithm: str,
    algorithm_version: str,
    supported_formats: tuple[str, ...],
    required_assumptions: tuple[str, ...],
    expected_failure_modes: tuple[str, ...],
    operational_limits: tuple[str, ...],
    reason: str,
    shape: tuple[int, int] = (1, 1),
) -> ClassicalForensicResult:
    status = "ANALYSIS_FAILED" if reason.startswith("ANALYSIS_FAILED") else "UNSUPPORTED"
    h, w = max(1, shape[0]), max(1, shape[1])
    return ClassicalForensicResult(
        algorithm=algorithm,
        algorithm_version=algorithm_version,
        status=status,
        supported_formats=supported_formats,
        required_assumptions=required_assumptions,
        expected_failure_modes=expected_failure_modes,
        operational_limits=operational_limits,
        anomaly_map=np.zeros((h, w), dtype=np.float32),
        reliability_map=np.zeros((h, w), dtype=np.float32),
        summary_metrics={},
        benign_confounder_warnings=(reason,),
        non_cryptographic_disclaimer="Classical signal-level forensic indicators are statistical heuristics, not cryptographic proof of tampering or authenticity (Rule 8).",
        failure_reason=reason,
    )
