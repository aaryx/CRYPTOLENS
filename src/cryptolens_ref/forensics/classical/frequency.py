"""Local 2D DCT spectral high/mid-band energy deviation analyzer."""

from __future__ import annotations

import numpy as np
from PIL import Image
from scipy.fft import dctn

from .base import ClassicalForensicResult, check_image_bounds, empty_unsupported_result


class LocalFrequencyAnalyzer:
    algorithm = "classical_local_freq"
    algorithm_version = "cryptolens.classical.local_freq.v1"
    supported_formats = ("PNG", "JPEG", "WEBP")
    required_assumptions = (
        "Assumes local inpainting, resampling, or heavy smoothing disrupts local mid/high-frequency DCT spectral slopes relative to image-wide norms.",
    )
    expected_failure_modes = (
        "Naturally smooth backgrounds (sky, walls, vignette blur) exhibit strong low-pass frequency ratios cleanly.",
    )
    operational_limits = ("Requires >=32x32 resolution and max 24M pixels.",)

    def __init__(self, block_size: int = 32) -> None:
        self.block_size = max(16, int(block_size))

    def analyze(self, image: Image.Image) -> ClassicalForensicResult:
        bounds = check_image_bounds(image, min_dim=max(32, self.block_size))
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

        gray = np.asarray(image.convert("L"), dtype=np.float32)
        h, w = gray.shape
        bs = self.block_size
        bh, bw = h // bs, w // bs
        ratios = np.zeros((bh, bw), dtype=np.float32)
        half = bs // 2
        for r in range(bh):
            for c in range(bw):
                blk = gray[r * bs : (r + 1) * bs, c * bs : (c + 1) * bs]
                spec = np.abs(dctn(blk - blk.mean(), type=2, norm="ortho"))
                total_ac = float(spec.sum()) + 1e-3
                high_ac = float(spec[half:, :].sum() + spec[:half, half:].sum())
                ratios[r, c] = high_ac / total_ac

        med = float(np.median(ratios))
        mad = float(np.median(np.abs(ratios - med))) / 0.6745 + 0.04
        blk_anom = np.clip(np.abs(ratios - med) / (3.5 * mad), 0.0, 1.0).astype(np.float32)
        anom_full = np.asarray(Image.fromarray(blk_anom, mode="F").resize((w, h), Image.BILINEAR), dtype=np.float32)
        rel_full = np.full((h, w), 0.65, dtype=np.float32)

        return ClassicalForensicResult(
            algorithm=self.algorithm,
            algorithm_version=self.algorithm_version,
            status="OK",
            supported_formats=self.supported_formats,
            required_assumptions=self.required_assumptions,
            expected_failure_modes=self.expected_failure_modes,
            operational_limits=self.operational_limits,
            anomaly_map=np.clip(anom_full, 0.0, 1.0).astype(np.float32),
            reliability_map=rel_full,
            summary_metrics={
                "median_high_freq_ratio": round(med, 5),
                "mean_anomaly": round(float(anom_full.mean()), 5),
                "p95_anomaly": round(float(np.percentile(anom_full, 95)), 5),
            },
            benign_confounder_warnings=("Depth-of-field bokeh or smooth textures shift spectral rolloff without manipulation.",),
            non_cryptographic_disclaimer="Local frequency spectrum anomalies are heuristic signals, not proof of image manipulation.",
        )
