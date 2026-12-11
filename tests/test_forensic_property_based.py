"""Property-based Hypothesis tests for M05 passive forensics invariants."""

from __future__ import annotations

import io
import json
from pathlib import Path

from hypothesis import given, settings, strategies as st
import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.forensics.calibration import FittedDetectorCalibration, compute_ece_and_brier
from cryptolens_ref.forensics.classical import ElaAnalyzer, LocalFrequencyAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization
from cryptolens_ref.forensics.preprocessing import (
    canonicalize_for_forensics,
    invert_exif_transform,
    map_output_to_oriented,
    prepare_model_layout,
)
from cryptolens_ref.forensics.backend import RawLearnedForensicOutputs
from cryptolens_ref.forensics.reporting import build_localization_report


@given(
    h=st.integers(min_value=36, max_value=96),
    w=st.integers(min_value=36, max_value=96),
    orientation=st.integers(min_value=1, max_value=8),
    y_rel=st.floats(min_value=0.1, max_value=0.8),
    x_rel=st.floats(min_value=0.1, max_value=0.8),
)
@settings(max_examples=25, deadline=None)
def test_prop_exif_orientation_invertibility_arbitrary_dimensions(
    h: int, w: int, orientation: int, y_rel: float, x_rel: float
):
    sensor = np.zeros((h, w, 3), dtype=np.uint8)
    py = max(1, min(h - 2, int(round(y_rel * (h - 1)))))
    px = max(1, min(w - 2, int(round(x_rel * (w - 1)))))
    sensor[py - 1 : py + 2, px - 1 : px + 2] = [255, 10, 10]

    exif = Image.Exif()
    exif[0x0112] = orientation
    buf = io.BytesIO()
    Image.fromarray(sensor, mode="RGB").save(buf, format="JPEG", quality=98, exif=exif)

    canon = canonicalize_for_forensics(buf.getvalue())
    oriented_red = (canon.oriented_rgb[:, :, 0] > 170).astype(np.float32)
    assert oriented_red.sum() >= 1.0
    recovered = invert_exif_transform(oriented_red, orientation)
    assert recovered.shape == (h, w)
    assert recovered[py, px] > 0.5


@given(
    h=st.integers(min_value=33, max_value=111),
    w=st.integers(min_value=33, max_value=111),
    align=st.sampled_from([8, 16, 32]),
)
@settings(max_examples=20, deadline=None)
def test_prop_direct_pad_zero_bleed_from_padded_strip(h: int, w: int, align: int):
    rgb = np.full((h, w, 3), 100, dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())
    layout = prepare_model_layout(canon, mode="direct_multiple_pad", align=align)

    mh, mw = layout.model_input_shape
    assert mh >= h and mw >= w
    assert mh % align == 0 and mw % align == 0

    raw = np.full((mh, mw), 0.15, dtype=np.float32)
    raw[h:, :] = 1.0
    raw[:, w:] = 1.0
    mapped = map_output_to_oriented(raw, layout, is_discrete=False)
    assert mapped.map.shape == (h, w)
    assert float(mapped.map.max()) == pytest.approx(0.15, abs=1e-5)


@given(
    raw_scores=st.lists(st.floats(min_value=0.0, max_value=1.0), min_size=5, max_size=20),
    coef=st.floats(min_value=0.0, max_value=10.0),
    intercept=st.floats(min_value=-5.0, max_value=5.0),
)
@settings(max_examples=25, deadline=None)
def test_prop_platt_monotonic_and_ece_bounded(raw_scores: list[float], coef: float, intercept: float):
    cal = FittedDetectorCalibration(
        detector_id="prop",
        platt_coef=coef,
        platt_intercept=intercept,
        image_threshold=0.5,
        pixel_threshold=0.5,
        abstain_band=None,
        calibration_ece=0.0,
        calibration_brier=0.0,
        calibration_empirical_fpr=0.0,
        fit_sample_count=len(raw_scores),
        fit_cluster_count=1,
    )
    arr = np.sort(np.asarray(raw_scores, dtype=np.float64))
    probs = cal.apply_platt(arr)
    assert np.all(np.isfinite(probs))
    assert np.all((probs >= 0.0) & (probs <= 1.0))
    assert np.all(np.diff(probs) >= -1e-12)
    labels = np.array([i % 2 for i in range(len(raw_scores))], dtype=np.int32)
    ece, brier = compute_ece_and_brier(probs, labels)
    assert 0.0 <= ece <= 1.0
    assert 0.0 <= brier <= 1.0


@given(
    seed=st.integers(min_value=0, max_value=10000),
    score=st.floats(min_value=0.0, max_value=1.0),
)
@settings(max_examples=12, deadline=None)
def test_prop_classical_and_localization_bounded_deterministic(seed: int, score: float):
    rng = np.random.default_rng(seed)
    arr = rng.integers(20, 230, size=(64, 64, 3), dtype=np.uint8)
    pil = Image.fromarray(arr, mode="RGB")
    nres1 = NoiseResidualAnalyzer(block_size=16).analyze(pil)
    nres2 = NoiseResidualAnalyzer(block_size=16).analyze(pil)
    assert np.array_equal(nres1.anomaly_map, nres2.anomaly_map)
    assert np.all(np.isfinite(nres1.anomaly_map))
    assert float(nres1.anomaly_map.min()) >= 0.0 and float(nres1.anomaly_map.max()) <= 1.0

    fres = LocalFrequencyAnalyzer(block_size=32).analyze(pil)
    assert fres.anomaly_map.shape == (64, 64)
    assert np.all(np.isfinite(fres.anomaly_map))

    buf = io.BytesIO()
    pil.save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())
    raw_out = RawLearnedForensicOutputs(
        model_id="prop-model",
        model_version="v1",
        distribution_tier="PERMISSIVE_OPTIONAL_PLUGIN",
        image_raw_score=score,
        anomaly_map=nres1.anomaly_map,
        reliability_map=nres1.reliability_map,
        has_learned_reliability=False,
        native_output_shape=(4, 4),
        upsampled_for_alignment=True,
        artifact_hashes={"model": f"sha256:{'c'*64}"},
    )
    loc = analyze_passive_localization(canon, raw_out, LocalizationPolicyConfig())
    rep = build_localization_report(loc)
    assert "CRYPTOGRAPHIC_REFERENCE_MISMATCH" not in json.dumps(rep)
