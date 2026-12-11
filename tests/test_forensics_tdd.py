"""Test-Driven Development Suite for CRYPTOLENS Mission 05 Classical Forensics & Preprocessing (`M05-T05`, `M05-T07`)."""

from __future__ import annotations

import io
import numpy as np
from PIL import Image, ImageOps
import pytest

from cryptolens_ref.forensics.classical import (
    CopyMoveOrbAnalyzer,
    ElaAnalyzer,
    JpegBlockAnalyzer,
    LocalFrequencyAnalyzer,
    NoiseResidualAnalyzer,
)


def _textured_image(w: int = 256, h: int = 256, seed: int = 123) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    arr = np.zeros((h, w, 3), dtype=np.float32)
    arr[:, :, 0] = 110 + 50 * np.sin(xx / 12.0) + rng.normal(0, 8.0, (h, w))
    arr[:, :, 1] = 125 + 45 * np.cos(yy / 15.0) + rng.normal(0, 8.0, (h, w))
    arr[:, :, 2] = 105 + 40 * np.sin((xx + yy) / 19.0) + rng.normal(0, 8.0, (h, w))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def test_ela_exposes_explicit_metadata_limitations_and_disjoint_q_splice():
    base = np.asarray(_textured_image(256, 256, seed=1))
    donor_buf = io.BytesIO()
    _textured_image(256, 256, seed=2).save(donor_buf, format="JPEG", quality=45)
    donor = np.asarray(Image.open(io.BytesIO(donor_buf.getvalue())).convert("RGB"))
    spliced = base.copy()
    spliced[64:160, 64:160] = donor[64:160, 64:160]
    spliced_buf = io.BytesIO()
    Image.fromarray(spliced).save(spliced_buf, format="JPEG", quality=95)

    ela = ElaAnalyzer(resave_quality=90)
    res = ela.analyze(Image.open(io.BytesIO(spliced_buf.getvalue())), raw_bytes=spliced_buf.getvalue(), image_format="JPEG")
    assert res.algorithm_version == "cryptolens.classical.ela.v1"
    assert res.anomaly_map.shape == (256, 256)
    assert res.anomaly_map.dtype == np.float32
    assert "JPEG" in res.supported_formats
    assert res.required_assumptions and res.expected_failure_modes and res.operational_limits
    assert "not cryptographic proof" in res.non_cryptographic_disclaimer.lower()


def test_noise_residual_detects_local_injected_variance_and_flags_flat_regions():
    arr = np.asarray(_textured_image(256, 256, seed=7)).copy()
    rng = np.random.default_rng(99)
    # Inject strong high-frequency noise patch in bottom-right
    arr[144:224, 144:224] = np.clip(arr[144:224, 144:224].astype(np.float32) + rng.normal(0, 28, (80, 80, 3)), 0, 255).astype(np.uint8)
    # Flat uniform image -> low reliability region should be flagged rather than falsely sharp
    flat = Image.new("RGB", (128, 128), (120, 120, 120))

    noise = NoiseResidualAnalyzer(block_size=16)
    res_tamper = noise.analyze(Image.fromarray(arr))
    patch_mean = float(res_tamper.anomaly_map[160:208, 160:208].mean())
    bg_mean = float(res_tamper.anomaly_map[16:64, 16:64].mean())
    assert patch_mean > bg_mean

    res_flat = noise.analyze(flat)
    assert float(res_flat.reliability_map.mean()) < 0.25


def test_jpeg_bag_frequency_and_copymove_expose_separate_signals():
    img_arr = np.asarray(_textured_image(256, 256, seed=21)).copy()
    # Copy-move rich structured patch
    rng = np.random.default_rng(33)
    block = rng.integers(0, 255, (64, 64, 3), dtype=np.uint8)
    img_arr[16:80, 16:80] = block
    img_arr[160:224, 160:224] = block

    cm = CopyMoveOrbAnalyzer().analyze(Image.fromarray(img_arr))
    assert cm.anomaly_map.shape == (256, 256)
    assert cm.summary_metrics["matched_pair_count"] >= 4
    assert float(cm.anomaly_map[160:224, 160:224].max()) > 0.0

    # Smooth low-frequency patch (simulating removal blur) -> LocalFrequencyAnalyzer
    smoothed = img_arr.copy()
    smoothed[32:96, 144:208] = 128
    freq = LocalFrequencyAnalyzer(block_size=32).analyze(Image.fromarray(smoothed))
    assert freq.anomaly_map.shape == (256, 256)

    # JPEG block artifact grid
    buf = io.BytesIO()
    Image.fromarray(img_arr).save(buf, format="JPEG", quality=75)
    bag = JpegBlockAnalyzer().analyze(Image.open(io.BytesIO(buf.getvalue())), raw_bytes=buf.getvalue(), image_format="JPEG")
    assert bag.anomaly_map.shape == (256, 256)
    assert bag.status == "OK"

    # Unsupported tiny dimensions fail cleanly without crash
    res_tiny = LocalFrequencyAnalyzer().analyze(Image.new("RGB", (8, 8)))
    assert res_tiny.status == "UNSUPPORTED"
