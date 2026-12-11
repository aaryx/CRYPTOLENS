"""Local Haar-HH1 wavelet MAD noise-inconsistency analyzer."""

from __future__ import annotations

import numpy as np
from PIL import Image

from .base import ClassicalForensicResult, check_image_bounds, empty_unsupported_result


class NoiseResidualAnalyzer:
    algorithm = "classical_noise_mad"
    algorithm_version = "cryptolens.classical.noise_mad.v1"
    supported_formats = ("PNG", "JPEG", "WEBP")
    required_assumptions = (
        "Assumes unedited camera images possess locally homogeneous high-frequency sensor noise variance across textured regions.",
        "Assumes 16x16 blocks capture at least moderate gradient structure.",
    )
    expected_failure_modes = (
        "Smooth/flat regions (skies, walls) yield near-zero noise MAD -> flagged LOW_RELIABILITY rather than forged.",
        "Smartphone multi-frame HDR / portrait bokeh blurs alter noise variance benignly.",
    )
    operational_limits = ("Requires >=32x32 resolution and max 24M pixels.",)

    def __init__(self, block_size: int = 16) -> None:
        if block_size < 8 or block_size % 2 != 0:
            raise ValueError("block_size must be an even integer >= 8")
        self.block_size = int(block_size)

    def analyze(self, image: Image.Image) -> ClassicalForensicResult:
        bounds = check_image_bounds(image, min_dim=max(32, self.block_size * 2))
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
        # 2D Haar diagonal detail HH1 subband on adjacent 2x2 pixels
        h2, w2 = (h // 2) * 2, (w // 2) * 2
        g = gray[:h2, :w2]
        hh1 = 0.5 * (g[0::2, 0::2] - g[0::2, 1::2] - g[1::2, 0::2] + g[1::2, 1::2])
        grad = 0.5 * (np.abs(g[0::2, 1::2] - g[0::2, 0::2]) + np.abs(g[1::2, 0::2] - g[0::2, 0::2]))

        bs2 = self.block_size // 2
        bh, bw = hh1.shape[0] // bs2, hh1.shape[1] // bs2
        if bh == 0 or bw == 0:
            return empty_unsupported_result(
                algorithm=self.algorithm,
                algorithm_version=self.algorithm_version,
                supported_formats=self.supported_formats,
                required_assumptions=self.required_assumptions,
                expected_failure_modes=self.expected_failure_modes,
                operational_limits=self.operational_limits,
                reason="UNSUPPORTED: Insufficient blocks for noise MAD estimation",
                shape=(h, w),
            )

        blk_sigma = np.zeros((bh, bw), dtype=np.float32)
        blk_tex = np.zeros((bh, bw), dtype=np.float32)
        for r in range(bh):
            for c in range(bw):
                patch = hh1[r * bs2 : (r + 1) * bs2, c * bs2 : (c + 1) * bs2]
                med = float(np.median(patch))
                mad = float(np.median(np.abs(patch - med)))
                blk_sigma[r, c] = mad / 0.6745
                tpatch = grad[r * bs2 : (r + 1) * bs2, c * bs2 : (c + 1) * bs2]
                blk_tex[r, c] = float(np.mean(tpatch))

        # Estimate global baseline only over sufficiently textured regions when present
        textured = blk_sigma[blk_tex >= 1.5]
        ref_pool = textured if textured.size >= 4 else blk_sigma.reshape(-1)
        g_med = float(np.median(ref_pool))
        g_mad = float(np.median(np.abs(ref_pool - g_med))) / 0.6745 + 0.25

        # Deviations from global noise sigma weighted down smoothly where image is totally flat
        z_dev = np.abs(blk_sigma - g_med) / (g_mad + 0.5)
        blk_anom = np.clip(z_dev / 6.0, 0.0, 1.0).astype(np.float32)
        blk_rel = np.clip(blk_tex / 6.0, 0.05, 0.90).astype(np.float32)

        anom_full = np.asarray(
            Image.fromarray(blk_anom, mode="F").resize((w, h), Image.BILINEAR),
            dtype=np.float32,
        )
        rel_full = np.asarray(
            Image.fromarray(blk_rel, mode="F").resize((w, h), Image.BILINEAR),
            dtype=np.float32,
        )
        return ClassicalForensicResult(
            algorithm=self.algorithm,
            algorithm_version=self.algorithm_version,
            status="OK",
            supported_formats=self.supported_formats,
            required_assumptions=self.required_assumptions,
            expected_failure_modes=self.expected_failure_modes,
            operational_limits=self.operational_limits,
            anomaly_map=np.clip(anom_full, 0.0, 1.0).astype(np.float32),
            reliability_map=np.clip(rel_full, 0.0, 1.0).astype(np.float32),
            summary_metrics={
                "global_noise_sigma_est": round(g_med, 4),
                "mean_anomaly": round(float(anom_full.mean()), 5),
                "p95_anomaly": round(float(np.percentile(anom_full, 95)), 5),
                "mean_reliability": round(float(rel_full.mean()), 5),
            },
            benign_confounder_warnings=("Flat regions, out-of-focus bokeh, and global denoising sharply reduce noise-residual reliability.",),
            non_cryptographic_disclaimer="Haar HH1 noise deviations are non-cryptographic statistical indicators, not proof of tampering.",
        )
