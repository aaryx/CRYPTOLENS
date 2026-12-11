"""TDD tests for M05-T10 calibration fitting, split leakage guard, ECE, and AURC."""

from __future__ import annotations

import numpy as np
import pytest

from cryptolens_ref.forensics.calibration import (
    cluster_bootstrap_ci,
    compute_auprc,
    compute_auroc,
    compute_ece_and_brier,
    compute_risk_coverage_aurc,
    fit_calibration_on_split,
)


def test_split_leakage_guard_rejects_pilot_eval_during_fit():
    with pytest.raises(ValueError, match="Split leakage guard triggered"):
        fit_calibration_on_split(
            detector_id="test",
            raw_scores=np.array([0.1, 0.9]),
            labels=np.array([0, 1]),
            source_ids=["s1", "s2"],
            pixel_probs_pos=[np.full((8, 8), 0.8, dtype=np.float32)],
            pixel_masks_pos=[np.ones((8, 8), dtype=np.uint8)],
            pixel_probs_neg=[np.full((8, 8), 0.1, dtype=np.float32)],
            split_names=["calibration", "pilot_eval"],
        )


def test_platt_fit_aurc_and_cluster_bootstrap_ci():
    scores = np.array([0.10, 0.15, 0.22, 0.28, 0.45, 0.65, 0.78, 0.82, 0.91, 0.94])
    labels = np.array([0, 0, 0, 0, 0, 1, 1, 1, 1, 1])
    sources = ["c0", "c0", "c1", "c1", "c2", "c3", "c3", "c4", "c4", "c5"]

    cal = fit_calibration_on_split(
        detector_id="dummy-det",
        raw_scores=scores,
        labels=labels,
        source_ids=sources,
        pixel_probs_pos=[np.full((8, 8), 0.8, dtype=np.float32) for _ in range(5)],
        pixel_masks_pos=[np.ones((8, 8), dtype=np.uint8) for _ in range(5)],
        pixel_probs_neg=[np.full((8, 8), 0.1, dtype=np.float32) for _ in range(5)],
        split_names=["calibration"] * len(scores),
    )
    probs = cal.apply_platt(scores)
    assert compute_auroc(probs, labels) == pytest.approx(1.0)
    assert compute_auprc(probs, labels) == pytest.approx(1.0)
    ece, brier = compute_ece_and_brier(probs, labels)
    assert 0.0 <= ece <= 0.35
    assert 0.0 <= brier <= 0.25

    aurc = compute_risk_coverage_aurc(probs, labels, cal.image_threshold)
    assert aurc["full_coverage_risk"] == pytest.approx(0.0)
    assert aurc["aurc"] == pytest.approx(0.0)

    ci = cluster_bootstrap_ci(
        source_ids=sources,
        probs=probs,
        labels=labels,
        threshold=cal.image_threshold,
        n_boot=200,
    )
    assert ci["auroc_ci95"]["high"] == pytest.approx(1.0)


def test_auroc_handles_exact_ties_symmetrically():
    assert compute_auroc(np.array([0.5, 0.5]), np.array([0, 1])) == pytest.approx(0.5)
    assert compute_auroc(np.array([0.2, 0.2, 0.8]), np.array([0, 1, 1])) == pytest.approx(0.75)
