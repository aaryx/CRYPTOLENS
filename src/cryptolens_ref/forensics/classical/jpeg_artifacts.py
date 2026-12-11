"""JPEG 8x8 block-artifact grid inconsistency analyzer."""

from __future__ import annotations

import numpy as np
from PIL import Image

from .base import ClassicalForensicResult, check_image_bounds, empty_unsupported_result


class JpegBlockAnalyzer:
    algorithm = "classical_jpeg_bag"
    algorithm_version = "cryptolens.classical.jpeg_bag.v1"
    supported_formats = ("JPEG", "PNG")
    required_assumptions = (
        "Assumes primary JPEG compression leaves detectable 8x8 block boundary discontinuities misaligned or mismatched in spliced regions.",
    )
    expected_failure_modes = (
        "Lossless camera captures saved directly as PNG show no 8x8 block grid.",
        "Resized or non-mod-8 cropped assets shift the global 8x8 boundary grid.",
    )
    operational_limits = ("Requires >=32x32 resolution and max 24M pixels.",)

    def __init__(self, cell_size: int = 32) -> None:
        self.cell_size = max(16, (int(cell_size) // 8) * 8)

    def analyze(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        image_format: str | None = None,
    ) -> ClassicalForensicResult:
        bounds = check_image_bounds(image, min_dim=32)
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

        y = np.asarray(image.convert("L"), dtype=np.float32)
        h, w = y.shape
        # Measure absolute horizontal and vertical step jumps and compare 8-px multiples vs interior
        dh = np.abs(np.diff(y, axis=1, prepend=y[:, :1]))
        dv = np.abs(np.diff(y, axis=0, prepend=y[:1, :]))

        bh, bw = h // self.cell_size, w // self.cell_size
        if bh == 0 or bw == 0:
            return empty_unsupported_result(
                algorithm=self.algorithm,
                algorithm_version=self.algorithm_version,
                supported_formats=self.supported_formats,
                required_assumptions=self.required_assumptions,
                expected_failure_modes=self.expected_failure_modes,
                operational_limits=self.operational_limits,
                reason="UNSUPPORTED: Insufficient dimensions for block grid cell",
                shape=(h, w),
            )

        scores = np.zeros((bh, bw), dtype=np.float32)
        for r in range(bh):
            for c in range(bw):
                ys, xs = r * self.cell_size, c * self.cell_size
                sub_h = dh[ys : ys + self.cell_size, xs : xs + self.cell_size]
                sub_v = dv[ys : ys + self.cell_size, xs : xs + self.cell_size]
                # Compare 8-aligned edges (col % 8 == 0) vs interior (col % 8 == 4)
                b_edge = float(sub_h[:, 8::8].mean() + sub_v[8::8, :].mean())
                b_mid = float(sub_h[:, 4::8].mean() + sub_v[4::8, :].mean())
                scores[r, c] = b_edge / (b_mid + 1.0) - 1.0

        med_bag = float(np.median(scores))
        mad_bag = float(np.median(np.abs(scores - med_bag))) / 0.6745 + 0.05
        cell_anom = np.clip(np.abs(scores - med_bag) / (4.0 * mad_bag), 0.0, 1.0).astype(np.float32)
        anom_full = np.asarray(Image.fromarray(cell_anom, mode="F").resize((w, h), Image.BILINEAR), dtype=np.float32)

        is_jpeg = (image_format or "").upper() in ("JPEG", "JPG") or (raw_bytes is not None and raw_bytes[:2] == b"\xff\xd8")
        rel_val = 0.70 if is_jpeg else 0.35
        rel_full = np.full((h, w), rel_val, dtype=np.float32)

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
                "is_jpeg_input": is_jpeg,
                "median_grid_ratio": round(med_bag, 5),
                "p95_anomaly": round(float(np.percentile(anom_full, 95)), 5),
            },
            benign_confounder_warnings=("Lossless PNG images or resized/cropped photos reduce JPEG grid reliability.",),
            non_cryptographic_disclaimer="Block artifact ratios reflect JPEG quantization history and compression boundaries, never cryptographic proof.",
        )
