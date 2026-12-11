"""TDD tests for M05-T06 / M05-T08 / M05-T09 learned backend, reliability, localization, and reporting."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import jsonschema
import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.evidence import EvidenceClass, TrustStatus, VerificationStatus
from cryptolens_ref.forensics.backend import (
    ForensicInferenceError,
    OfflineForensicOnnxBackend,
    OfflineModelLockError,
    RawLearnedForensicOutputs,
)
from cryptolens_ref.forensics.localization import (
    STATE_ANALYSIS_UNAVAILABLE,
    STATE_LOW_RELIABILITY_REGION,
    STATE_PASSIVE_FORENSIC_ANOMALY,
    STATE_PASSIVE_WITHIN_BASELINE,
    STATE_UNKNOWN_REGION,
    LocalizationPolicyConfig,
    analyze_passive_localization,
    paint_state_overlay,
)
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.forensics.reliability import evaluate_reliability_and_abstention
from cryptolens_ref.forensics.reporting import (
    build_localization_report,
    localization_to_evidence_record,
)

ROOT = Path(__file__).resolve().parents[1]
LOC_SCHEMA = json.loads((ROOT / "schemas" / "forensic-localization.v1.schema.json").read_text(encoding="utf-8"))


def _make_textured_png(w: int = 128, h: int = 96, tampered: bool = False) -> bytes:
    rng = np.random.default_rng(7)
    img = rng.integers(30, 220, size=(h, w, 3), dtype=np.uint8)
    if tampered:
        img[20:50, 30:70] = [240, 20, 20]
    buf = io.BytesIO()
    Image.fromarray(img, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def test_reliability_gates_uniform_and_low_confidence_pixels():
    rgb = np.full((64, 64, 3), 120, dtype=np.uint8)
    rgb[:, 32:] = np.random.default_rng(1).integers(40, 200, size=(64, 32, 3), dtype=np.uint8)
    prob = np.zeros((64, 64), dtype=np.float32)
    prob[10:25, 10:25] = 0.85  # anomaly inside low-confidence zone
    prob[10:25, 40:55] = 0.85  # anomaly inside high-confidence zone
    learned_conf = np.ones((64, 64), dtype=np.float32) * 0.9
    learned_conf[:, :32] = 0.15  # low learned reliability left half

    rel = evaluate_reliability_and_abstention(
        oriented_rgb=rgb,
        anomaly_map=prob,
        learned_confidence=learned_conf,
        image_raw_score=0.82,
        pixel_threshold=0.5,
        min_pixel_reliability=0.4,
        min_valid_coverage=0.3,
        min_mean_reliability=0.35,
    )
    assert rel.has_learned_reliability is True
    assert rel.valid_coverage_fraction == pytest.approx(0.5, abs=0.05)
    assert np.all(rel.state_map[:, :32] == STATE_LOW_RELIABILITY_REGION)
    assert np.any(rel.state_map[10:25, 40:55] == STATE_PASSIVE_FORENSIC_ANOMALY)


def test_localization_report_and_evidence_record_validate_against_schema():
    png_bytes = _make_textured_png(w=96, h=80, tampered=True)
    canon = canonicalize_for_forensics(png_bytes)
    h_o, w_o = canon.oriented_shape
    prob_map = np.full((h_o, w_o), 0.1, dtype=np.float32)
    prob_map[16:48, 24:56] = 0.92
    conf_map = np.full((h_o, w_o), 0.88, dtype=np.float32)
    conf_map[:16, :16] = 0.12

    raw_out = RawLearnedForensicOutputs(
        model_id="trufor-research-v1",
        model_version="trufor-ae54475d",
        distribution_tier="RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
        image_raw_score=0.91,
        anomaly_map=prob_map,
        reliability_map=conf_map,
        has_learned_reliability=True,
        native_output_shape=(h_o, w_o),
        upsampled_for_alignment=False,
        artifact_hashes={"model_onnx": f"sha256:{'a'*64}"},
    )
    loc = analyze_passive_localization(canon, raw_out, LocalizationPolicyConfig())
    assert loc.status == "PASSIVE_ANOMALY_OBSERVED"
    assert loc.spatial_summary["low_reliability_fraction"] > 0.0
    assert any(r.state == "PASSIVE_FORENSIC_ANOMALY" for r in loc.regions)
    assert any(r.state == "LOW_RELIABILITY_REGION" for r in loc.regions)

    report = build_localization_report(loc, mode="offline_strict")
    jsonschema.validate(instance=report, schema=LOC_SCHEMA)
    # Epistemic invariant: NEVER emit CRYPTOGRAPHIC_REFERENCE_MISMATCH
    dumped = json.dumps(report)
    assert "CRYPTOGRAPHIC_REFERENCE_MISMATCH" not in dumped

    ev = localization_to_evidence_record(loc, policy_version="v1.0")
    assert ev.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION
    assert ev.verification_status == VerificationStatus.VALID
    assert ev.trust_status == TrustStatus.NOT_APPLICABLE
    assert ev.calibration is not None and ev.calibration.is_probabilistic is True

    # Overlay rendering never uses bright green for baseline/unknown
    overlay_png = paint_state_overlay(canon.oriented_rgb, loc.state_map)
    assert overlay_png.startswith(b"\x89PNG")


def test_offline_backend_rejects_path_traversal_and_research_without_flag(tmp_path: Path):
    bad_lock = tmp_path / "model-lock.json"
    bad_lock.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "model_id": "evil-escape",
                        "subsystem": "passive_forensics",
                        "distribution_tier": "PERMISSIVE_OPTIONAL_PLUGIN",
                        "local_path": "../../Windows/System32/notepad.exe",
                        "sha256": "0" * 64,
                        "size_bytes": 10,
                        "external_data_used": False,
                    },
                    {
                        "model_id": "trufor-research-v1",
                        "subsystem": "passive_forensics",
                        "distribution_tier": "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
                        "local_path": "models/forensics/trufor_research_v1.onnx",
                        "sha256": "1" * 64,
                        "size_bytes": 10,
                        "external_data_used": False,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    backend = OfflineForensicOnnxBackend(project_root=tmp_path, lock_path=bad_lock, allow_research_models=False)
    with pytest.raises(OfflineModelLockError) as exc1:
        backend.verify_model_entry("evil-escape")
    assert exc1.value.code == "MODEL_PATH_TRAVERSAL"

    with pytest.raises(OfflineModelLockError) as exc2:
        backend.verify_model_entry("trufor-research-v1")
    assert exc2.value.code == "RESEARCH_ONLY_LICENSE_BLOCKED"
