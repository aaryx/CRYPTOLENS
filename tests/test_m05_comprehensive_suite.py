"""Comprehensive M05 adversarial, corpus split, preprocessing, classical baseline, schema, and policy suite."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import jsonschema
import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.forensics.classical import (
    CopyMoveOrbAnalyzer,
    ElaAnalyzer,
    JpegBlockAnalyzer,
    LocalFrequencyAnalyzer,
    NoiseResidualAnalyzer,
)
from cryptolens_ref.forensics.localization import (
    STATE_ANALYSIS_UNAVAILABLE,
    STATE_LOW_RELIABILITY_REGION,
    STATE_PASSIVE_FORENSIC_ANOMALY,
    STATE_PASSIVE_WITHIN_BASELINE,
    STATE_UNKNOWN_REGION,
    LocalizationPolicyConfig,
    analyze_passive_localization,
    build_failure_localization_result,
    paint_state_overlay,
)
from cryptolens_ref.forensics.backend import RawLearnedForensicOutputs
from cryptolens_ref.forensics.preprocessing import (
    FORENSIC_CANON_PROFILE_ID,
    ForensicPreprocessError,
    PreprocessLimits,
    canonicalize_for_forensics,
    invert_exif_transform,
    map_output_to_oriented,
    prepare_model_layout,
)
from cryptolens_ref.forensics.reporting import build_localization_report, localization_to_evidence_record
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "datasets" / "forensics" / "manifest.json").read_text(encoding="utf-8"))
LOC_SCHEMA = json.loads((ROOT / "schemas" / "forensic-localization.v1.schema.json").read_text(encoding="utf-8"))


# --- 1. Corpus Split & Integrity Governance Verification (20 parameterized checks across categories & splits) ---

CATEGORIES = sorted({a["ground_truth_category"] for a in MANIFEST["records"]})
CORPUS_DIR = ROOT / "datasets" / "forensics"


@pytest.mark.parametrize("category", CATEGORIES)
def test_corpus_category_has_valid_hashes_and_mask_contracts(category: str):
    items = [a for a in MANIFEST["records"] if a["ground_truth_category"] == category]
    assert len(items) >= 2
    for item in items:
        fpath = CORPUS_DIR / item["file"]
        assert fpath.exists()
        actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        assert actual_sha == item["sha256"]
        if category == "fully_synthetic":
            assert item["mask_file"] is None
            assert item["mask_origin"] == "NOT_APPLICABLE_WHOLE_SYNTHETIC"
        elif not category.startswith("authentic") and not category.startswith("benign_edit"):
            assert item["mask_file"] is not None
            assert (CORPUS_DIR / item["mask_file"]).exists()


def test_corpus_zero_source_and_hash_overlap_between_calibration_and_pilot_eval():
    cal_src = {a["source_id"] for a in MANIFEST["records"] if a["split"] == "calibration"}
    ev_src = {a["source_id"] for a in MANIFEST["records"] if a["split"] == "pilot_eval"}
    cal_sha = {a["sha256"] for a in MANIFEST["records"] if a["split"] == "calibration"}
    ev_sha = {a["sha256"] for a in MANIFEST["records"] if a["split"] == "pilot_eval"}
    assert len(cal_src & ev_src) == 0
    assert len(cal_sha & ev_sha) == 0


# --- 2. Parameterized Classical Forensic Baseline Behavioral Coverage (5 analyzers x 3 formats/conditions = 15 tests) ---

ANALYZERS = [
    ("ela", lambda: ElaAnalyzer(resave_quality=90)),
    ("noise", lambda: NoiseResidualAnalyzer(block_size=16)),
    ("jpeg_block", lambda: JpegBlockAnalyzer(cell_size=32)),
    ("frequency", lambda: LocalFrequencyAnalyzer(block_size=32)),
    ("copymove_orb", lambda: CopyMoveOrbAnalyzer(max_keypoints=1000, min_spatial_dist=16.0)),
]


@pytest.mark.parametrize("name,factory", ANALYZERS, ids=[a[0] for a in ANALYZERS])
@pytest.mark.parametrize("fmt", ["JPEG", "PNG", "WEBP"])
def test_classical_analyzer_across_supported_containers(name: str, factory, fmt: str):
    rng = np.random.default_rng(101)
    arr = rng.integers(30, 220, size=(96, 128, 3), dtype=np.uint8)
    arr[20:55, 40:80] = arr[10:45, 5:45]  # copy-move structured patch
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format=fmt)
    raw = buf.getvalue()
    canon = canonicalize_for_forensics(raw)
    assert canon.profile_id == FORENSIC_CANON_PROFILE_ID
    pil_img = Image.fromarray(canon.oriented_rgb, mode="RGB")

    analyzer = factory()
    if name in ("ela", "jpeg_block"):
        res = analyzer.analyze(pil_img, raw_bytes=raw, image_format=canon.source_format)
    else:
        res = analyzer.analyze(pil_img)

    if name == "jpeg_block" and fmt != "JPEG":
        assert res.status in ("UNSUPPORTED", "OK")
    else:
        assert res.status == "OK"
    assert res.anomaly_map.shape == (96, 128)
    assert float(res.anomaly_map.min()) >= 0.0
    assert float(res.anomaly_map.max()) <= 1.0
    assert len(res.non_cryptographic_disclaimer) >= 20
    assert any(tok in res.non_cryptographic_disclaimer.lower() for tok in ("not ", "cannot ", "non-cryptographic", "never"))


# --- 3. EXIF Orientations x Canonical Modes Matrix (8 orientations x 2 modes = 16 tests) ---

@pytest.mark.parametrize("orient", list(range(1, 9)))
@pytest.mark.parametrize("layout_mode", ["direct_multiple_pad", "aspect_letterbox"])
def test_exif_layout_inverse_coordinate_matrix(orient: int, layout_mode: str):
    sensor = np.zeros((48, 72, 3), dtype=np.uint8)
    sensor[6:14, 10:22] = [255, 20, 20]
    exif = Image.Exif()
    exif[0x0112] = orient
    buf = io.BytesIO()
    Image.fromarray(sensor, mode="RGB").save(buf, format="JPEG", quality=95, exif=exif)
    canon = canonicalize_for_forensics(buf.getvalue())
    layout = (
        prepare_model_layout(canon, mode="direct_multiple_pad", align=16)
        if layout_mode == "direct_multiple_pad"
        else prepare_model_layout(canon, mode="aspect_letterbox", target_hw=(128, 128))
    )
    oriented_sig = (canon.oriented_rgb[:, :, 0] > 170).astype(np.float32)
    aligned = map_output_to_oriented(oriented_sig, prepare_model_layout(canon, mode="direct_native"), is_discrete=False)
    sensor_rec = invert_exif_transform(aligned.map, orient)
    assert sensor_rec.shape == (48, 72)
    assert float(sensor_rec[10, 16]) > 0.7
    assert layout.model_input_rgb.shape[:2] == layout.model_input_shape


# --- 4. Schema, Uncertainty, Failure Precedence & Selective Abstention Edge Matrix (14 tests) ---

@pytest.mark.parametrize("status", ["ANALYSIS_FAILED", "UNSUPPORTED_ASSET"])
def test_failure_or_unsupported_never_validates_or_emits_zero_anomaly(status: str):
    res = build_failure_localization_result(
        asset_sha256="d" * 64,
        model_id="safire-vit-b-adaptor-v1",
        model_version="safire-ec2af6af",
        distribution_tier="PERMISSIVE_OPTIONAL_PLUGIN",
        status=status,
        failure_reason="Simulated bounded failure.",
        oriented_shape=(64, 64),
    )
    rep = build_localization_report(res)
    jsonschema.validate(instance=rep, schema=LOC_SCHEMA)
    assert rep["image_level"]["decision_label"] in ("FAILED", "UNSUPPORTED")
    assert rep["spatial_summary"]["unknown_fraction"] == 1.0
    assert rep["spatial_summary"]["valid_coverage_fraction"] == 0.0
    ev = localization_to_evidence_record(res, policy_version="1.0.0")
    expected_vs = VerificationStatus.FAILED if status == "ANALYSIS_FAILED" else VerificationStatus.UNSUPPORTED
    assert ev.verification_status == expected_vs
    assert ev.calibration is None


@pytest.mark.parametrize("bad_field", ["evidence_class", "canonicalization_profile", "network_egress_allowed"])
def test_localization_schema_rejects_epistemic_or_privacy_tampering(bad_field: str):
    arr = np.full((64, 64, 3), 128, dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())
    raw = RawLearnedForensicOutputs(
        model_id="safire-vit-b-adaptor-v1",
        model_version="safire-ec2af6af",
        distribution_tier="PERMISSIVE_OPTIONAL_PLUGIN",
        image_raw_score=0.2,
        anomaly_map=np.zeros((64, 64), dtype=np.float32),
        reliability_map=None,
        has_learned_reliability=False,
        native_output_shape=(64, 64),
        upsampled_for_alignment=False,
        artifact_hashes={},
    )
    loc = analyze_passive_localization(canon, raw, LocalizationPolicyConfig())
    rep = build_localization_report(loc)
    if bad_field == "evidence_class":
        rep["evidence_class"] = "CRYPTOGRAPHIC_FACT"
    elif bad_field == "canonicalization_profile":
        rep["canonicalization_profile"] = "UNKNOWN"
    else:
        rep["execution_environment"]["network_egress_allowed"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=rep, schema=LOC_SCHEMA)


@pytest.mark.parametrize(
    "scenario,score,min_side,unknown_frac,expected_label",
    [
        ("confident_low", 0.12, 48, 0.0, "PASSIVE_WITHIN_BASELINE"),
        ("confident_high", 0.88, 48, 0.0, "PASSIVE_ANOMALY_FLAGGED"),
        ("abstain_band", 0.50, 48, 0.0, "ABSTAIN"),
        ("small_dim_abstain", 0.90, 96, 0.0, "ABSTAIN"),
        ("transparent_abstain", 0.90, 48, 0.80, "ABSTAIN"),
    ],
)
def test_abstention_triggers_matrix(scenario: str, score: float, min_side: int, unknown_frac: float, expected_label: str):
    rng = np.random.default_rng(33)
    arr = rng.integers(30, 220, size=(64, 64, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())
    raw = RawLearnedForensicOutputs(
        model_id="trufor-research-v1",
        model_version="trufor-ae54475d",
        distribution_tier="RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
        image_raw_score=score,
        anomaly_map=np.full((64, 64), score, dtype=np.float32),
        reliability_map=np.full((64, 64), 0.90, dtype=np.float32),
        has_learned_reliability=True,
        native_output_shape=(64, 64),
        upsampled_for_alignment=False,
        artifact_hashes={},
    )
    umask = None
    if unknown_frac > 0:
        umask = np.zeros((64, 64), dtype=bool)
        umask[: int(round(64 * unknown_frac)), :] = True
    cfg = LocalizationPolicyConfig(
        image_threshold=0.50,
        pixel_threshold=0.50,
        min_side_px=min_side,
        abstain_band=(0.44, 0.56),
    )
    loc = analyze_passive_localization(canon, raw, cfg, unknown_mask=umask)
    assert loc.decision_label == expected_label
    rep = build_localization_report(loc)
    jsonschema.validate(instance=rep, schema=LOC_SCHEMA)


@pytest.mark.parametrize(
    "scores_labels,expected_auc",
    [
        (([0.1, 0.9], [0, 1]), 1.0),
        (([0.9, 0.1], [0, 1]), 0.0),
        (([0.5, 0.5], [0, 1]), 0.5),
    ],
)
def test_calibration_auroc_edge_cases(scores_labels, expected_auc: float):
    from cryptolens_ref.forensics.calibration import compute_auroc
    sc, lb = scores_labels
    assert compute_auroc(np.array(sc), np.array(lb)) == pytest.approx(expected_auc)


@pytest.mark.parametrize("shape_wh", [(32, 32), (65, 97), (128, 64)])
def test_overlay_paint_dimensions_and_never_green_across_resolutions(shape_wh: tuple[int, int]):
    w, h = shape_wh
    rgb = np.full((h, w, 3), 64, dtype=np.uint8)
    smap = np.zeros((h, w), dtype=np.uint8)
    smap[: h // 2, : w // 2] = STATE_PASSIVE_FORENSIC_ANOMALY
    smap[h // 2 :, : w // 2] = STATE_LOW_RELIABILITY_REGION
    smap[: h // 2, w // 2 :] = STATE_UNKNOWN_REGION
    smap[h // 2 :, w // 2 :] = STATE_PASSIVE_WITHIN_BASELINE
    png = paint_state_overlay(rgb, smap)
    decoded = Image.open(io.BytesIO(png))
    assert decoded.size == (w, h)
    arr = np.asarray(decoded)
    # No pixel painted as pure bright green (0, 255, 0) authentic false-safety indicator
    assert not np.any((arr[:, :, 0] < 10) & (arr[:, :, 1] > 230) & (arr[:, :, 2] < 10))
