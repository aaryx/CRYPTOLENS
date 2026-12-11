"""Error-Level Analysis (ELA) classical baseline with explicit false-positive disclosures."""

from __future__ import annotations

import io
import numpy as np
from PIL import Image

from .base import ClassicalForensicResult, check_image_bounds, empty_unsupported_result


class ElaAnalyzer:
    algorithm = "classical_ela"
    algorithm_version = "cryptolens.classical.ela.v1"
    supported_formats = ("JPEG", "PNG", "WEBP")
    required_assumptions = (
        "Assumes manipulated or differently compressed regions quantize differently when re-saved at fixed JPEG quality.",
        "Assumes surrounding unedited image shares uniform prior quantization history.",
    )
    expected_failure_modes = (
        "High-contrast edges, typography, synthetic gradients, and bright highlights produce elevated ELA residuals cleanly in unedited images.",
        "Heavy social-media re-encoding overwrites historical quantization differences and suppresses ELA signal.",
    )
    operational_limits = ("Bounded to max 24M pixels; min_dimension=32 px.",)

    def __init__(self, resave_quality: int = 90) -> None:
        if not 30 <= resave_quality <= 98:
            raise ValueError("resave_quality must be in [30, 98]")
        self.resave_quality = int(resave_quality)

    def analyze(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        image_format: str | None = None,
    ) -> ClassicalForensicResult:
        bounds = check_image_bounds(image)
        if isinstance(bounds, str):
            return empty_unsupported_result(
                algorithm=self.algorithm,
                algorithm_version=self.algorithm_version,
                supported_formats=self.supported_formats,
                required_assumptions=self.required_assumptions,
                expected_failure_modes=self.expected_failure_modes,
                operational_limits=self.operational_limits,
                reason=bounds,
            )

        rgb = image.convert("RGB")
        buf = io.BytesIO()
        rgb.save(buf, format="JPEG", quality=self.resave_quality)
        resaved = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")

        diff = np.abs(np.asarray(rgb, dtype=np.float32) - np.asarray(resaved, dtype=np.float32))
        raw_gray = diff.mean(axis=2)  # [H, W] in [0, 255]
        # Bounded robust normalization relative to [0..35] residual span
        anom = np.clip(raw_gray / 35.0, 0.0, 1.0).astype(np.float32)

        # Edge-energy confounders reduce ELA reliability slightly on sharp gradients
        gx = np.abs(np.diff(np.asarray(rgb, dtype=np.float32).mean(axis=2), axis=1, prepend=0.0))
        rel = np.where(gx > 25.0, 0.45, 0.75).astype(np.float32)

        p99 = float(np.percentile(anom, 99))
        p50 = float(np.percentile(anom, 50))
        warnings = ["ELA triggers false positives on high-contrast edges, graphics, and benign lossless-to-JPEG saves."]
        if (image_format or "").upper() == "PNG":
            warnings.append("Input supplied as PNG/lossless: ELA highlights textures compressed on first JPEG pass cleanly without forgery.")
        return ClassicalForensicResult(
            algorithm=self.algorithm,
            algorithm_version=self.algorithm_version,
            status="OK",
            supported_formats=self.supported_formats,
            required_assumptions=self.required_assumptions,
            expected_failure_modes=self.expected_failure_modes,
            operational_limits=self.operational_limits,
            anomaly_map=anom,
            reliability_map=rel,
            summary_metrics={
                "resave_quality": self.resave_quality,
                "mean_anomaly": round(float(anom.mean()), 5),
                "p50_anomaly": round(p50, 5),
                "p99_anomaly": round(p99, 5),
                "p99_minus_p50_contrast": round(p99 - p50, 5),
                "raw_residual_max": round(float(raw_gray.max()), 3),
            },
            benign_confounder_warnings=tuple(warnings),
            non_cryptographic_disclaimer="ELA residuals reflect JPEG quantization sensitivity and high-contrast edges, not cryptographic proof.",
        )
