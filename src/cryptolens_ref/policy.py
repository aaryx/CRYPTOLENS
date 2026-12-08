"""Versioned deterministic policy configuration."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyConfig:
    policy_version: str = "1.0.0"
    mode: str = "offline_strict"
    forbid_scalar_averaging: bool = True
    require_revocation_check_for_full_trust: bool = True
    trust_list_max_age_days: int = 30
    passive_suspicion_threshold: float = 0.5
    watermark_max_fpr: float = 1e-3
    min_image_dimension_px: int = 64
    max_file_bytes: int = 64 * 1024 * 1024
    max_total_pixels: int = 24_000_000
    abstain_on_degraded_input: bool = True

    def __post_init__(self) -> None:
        if not self.policy_version.strip():
            raise ValueError("policy_version must be non-empty")
        if self.mode not in ("offline_strict", "cached_trust_bundle"):
            raise ValueError(f"Unsupported policy mode: {self.mode!r}")
        if self.forbid_scalar_averaging is not True:
            raise ValueError("Rule 16 violation: scalar averaging is strictly forbidden")
        if not math.isfinite(self.passive_suspicion_threshold) or not (0.0 <= self.passive_suspicion_threshold <= 1.0):
            raise ValueError("passive_suspicion_threshold must be in [0.0, 1.0]")
        if not math.isfinite(self.watermark_max_fpr) or not (0.0 < self.watermark_max_fpr <= 0.05):
            raise ValueError("watermark_max_fpr must be in (0.0, 0.05]")
        if self.min_image_dimension_px < 16 or self.max_file_bytes < 1024 or self.max_total_pixels < 256:
            raise ValueError("Invalid bounded resource threshold")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "cryptolens.policy.v1",
            "policy_version": self.policy_version,
            "mode": self.mode,
            "forbid_scalar_averaging": self.forbid_scalar_averaging,
            "require_revocation_check_for_full_trust": self.require_revocation_check_for_full_trust,
            "trust_list_max_age_days": self.trust_list_max_age_days,
            "passive_suspicion_threshold": self.passive_suspicion_threshold,
            "watermark_max_fpr": self.watermark_max_fpr,
            "min_image_dimension_px": self.min_image_dimension_px,
            "max_file_bytes": self.max_file_bytes,
            "max_total_pixels": self.max_total_pixels,
            "abstain_on_degraded_input": self.abstain_on_degraded_input,
        }


def validate_media_bounds(file_bytes: int, width: int, height: int, policy: PolicyConfig) -> str | None:
    """Return an operational failure/degradation code if bounds are violated, else None."""
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (file_bytes, width, height)):
        raise TypeError("file_bytes, width, and height must be non-boolean integers")
    if file_bytes <= 0 or file_bytes > policy.max_file_bytes:
        return "FAILED_FILE_SIZE_BOUNDS"
    if width <= 0 or height <= 0:
        return "FAILED_INVALID_DIMENSIONS"
    if width * height > policy.max_total_pixels:
        return "FAILED_DECOMPRESSION_PIXEL_BOMB"
    if min(width, height) < policy.min_image_dimension_px:
        return "DEGRADED_BELOW_MIN_DIMENSION"
    return None
