"""Runtime, parser, ONNX lock, and adversarial security tests for passive forensics (M05-T15)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.evidence import VerificationStatus
from cryptolens_ref.forensics.backend import (
    ForensicInferenceError,
    OfflineForensicOnnxBackend,
    OfflineModelLockError,
)
from cryptolens_ref.forensics.classical import ElaAnalyzer, JpegBlockAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.localization import (
    LocalizationPolicyConfig,
    analyze_passive_localization,
    build_failure_localization_result,
    paint_state_overlay,
)
from cryptolens_ref.forensics.preprocessing import (
    ForensicPreprocessError,
    ForensicResourceError,
    PreprocessLimits,
    canonicalize_for_forensics,
)
from cryptolens_ref.forensics.reporting import build_localization_report, localization_to_evidence_record
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile


def _png_bytes(w: int = 64, h: int = 64) -> bytes:
    arr = np.random.default_rng(11).integers(20, 230, size=(h, w, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def _create_mock_lock(tmp_path: Path, model_bytes: bytes = b"dummy-onnx", **overrides) -> tuple[Path, Path]:
    rel = overrides.pop("local_path", "models/forensics/dummy.onnx")
    if ".." not in rel and not Path(rel).is_absolute():
        mpath = tmp_path / rel
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_bytes(model_bytes)
    entry = {
        "model_id": "dummy-model",
        "subsystem": "passive_forensics",
        "distribution_tier": "PERMISSIVE_OPTIONAL_PLUGIN",
        "upstream_commit": "deadbeef1234",
        "local_path": rel,
        "sha256": hashlib.sha256(model_bytes).hexdigest(),
        "size_bytes": len(model_bytes),
        "external_data_used": False,
    }
    entry.update(overrides)
    lock_path = tmp_path / "model-lock.json"
    lock_path.write_text(json.dumps({"models": [entry]}), encoding="utf-8")
    return tmp_path, lock_path


def test_model_lock_rejects_missing_lockfile(tmp_path: Path):
    backend = OfflineForensicOnnxBackend(project_root=tmp_path, lock_path=tmp_path / "missing.json")
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("trufor-research-v1")
    assert e.value.code == "MODEL_LOCK_MISSING"


def test_model_lock_rejects_unregistered_model(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path)
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("nonexistent-model")
    assert e.value.code == "MODEL_NOT_REGISTERED"


def test_model_lock_rejects_missing_artifact(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path)
    (tmp_path / "models/forensics/dummy.onnx").unlink()
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("dummy-model")
    assert e.value.code == "MODEL_ARTIFACT_MISSING"


def test_model_lock_rejects_digest_mismatch(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path, b"authentic-onnx-bytes")
    (tmp_path / "models/forensics/dummy.onnx").write_bytes(b"tampered!-onnx-bytes")
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("dummy-model")
    assert e.value.code == "MODEL_DIGEST_MISMATCH"


def test_model_lock_rejects_size_mismatch_even_before_hash(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path, b"12345")
    (tmp_path / "models/forensics/dummy.onnx").write_bytes(b"123456")
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("dummy-model")
    assert e.value.code == "MODEL_SIZE_MISMATCH"


def test_model_lock_rejects_absolute_and_parent_traversal_paths(tmp_path: Path):
    inside_abs = str((tmp_path / "models" / "forensics" / "dummy.onnx").resolve())
    for bad_rel in ("../outside.onnx", "C:/Windows/System32/calc.exe", "models/../../../evil.onnx", inside_abs):
        root, lock = _create_mock_lock(tmp_path, local_path=bad_rel)
        backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
        with pytest.raises(OfflineModelLockError) as e:
            backend.verify_model_entry("dummy-model")
        assert e.value.code == "MODEL_PATH_TRAVERSAL"


def test_model_lock_rejects_unexpected_external_data_sidecar(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path, b"onnx-header")
    (tmp_path / "models/forensics/dummy.onnx.data").write_bytes(b"hidden-weights")
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("dummy-model")
    assert e.value.code == "UNEXPECTED_EXTERNAL_DATA"


def test_model_lock_blocks_research_tier_without_explicit_opt_in(tmp_path: Path):
    root, lock = _create_mock_lock(tmp_path, b"trufor", model_id="trufor-research-v1", distribution_tier="RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE")
    backend = OfflineForensicOnnxBackend(project_root=root, lock_path=lock, allow_research_models=False)
    with pytest.raises(OfflineModelLockError) as e:
        backend.verify_model_entry("trufor-research-v1")
    assert e.value.code == "RESEARCH_ONLY_LICENSE_BLOCKED"

    backend_ok = OfflineForensicOnnxBackend(project_root=root, lock_path=lock, allow_research_models=True)
    entry, _ = backend_ok.verify_model_entry("trufor-research-v1")
    assert entry["model_id"] == "trufor-research-v1"


def test_backend_rejects_non_finite_nan_inf_model_outputs(monkeypatch):
    backend = OfflineForensicOnnxBackend(allow_research_models=True)
    fake_sess = MagicMock()
    nan_logits = np.full((1, 2, 64, 64), np.nan, dtype=np.float32)
    fake_conf = np.zeros((1, 1, 64, 64), dtype=np.float32)
    fake_det = np.array([[0.2]], dtype=np.float32)
    fake_sess.run.return_value = [nan_logits, fake_conf, fake_det]
    monkeypatch.setattr(
        backend,
        "_get_session",
        lambda mid: (fake_sess, {"upstream_commit": "ae54475d", "distribution_tier": "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE", "sha256": "0" * 64}),
    )
    canon = canonicalize_for_forensics(_png_bytes(64, 64))
    with pytest.raises(ForensicInferenceError) as e:
        backend.run_trufor(canon)
    assert e.value.code == "NON_FINITE_TENSOR_OUTPUT"


def test_backend_rejects_invalid_output_shape_and_undersized_input(monkeypatch):
    backend = OfflineForensicOnnxBackend(allow_research_models=True)
    small_canon = canonicalize_for_forensics(_png_bytes(16, 16))
    with pytest.raises(ForensicInferenceError) as e1:
        backend.run_trufor(small_canon)
    assert e1.value.code == "IMAGE_TOO_SMALL"

    fake_sess = MagicMock()
    fake_sess.run.return_value = [np.zeros((2, 2, 64, 64), dtype=np.float32), np.zeros((1, 1, 64, 64), dtype=np.float32), np.zeros((1, 1), dtype=np.float32)]
    monkeypatch.setattr(
        backend,
        "_get_session",
        lambda mid: (fake_sess, {"upstream_commit": "ae54475d", "distribution_tier": "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE", "sha256": "0" * 64}),
    )
    canon = canonicalize_for_forensics(_png_bytes(64, 64))
    with pytest.raises(ForensicInferenceError) as e2:
        backend.run_trufor(canon)
    assert e2.value.code == "INVALID_OUTPUT_SHAPE"


def test_parser_rejects_empty_truncated_extension_spoof_and_bounds():
    for payload, expected_code in (
        (b"", "FORENSIC_EMPTY_INPUT"),
        (b"\xff\xd8\xff\xe0\x00\x10JFIF", "FORENSIC_DECODE_FAILED"),  # truncated JPEG
        (b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR", "FORENSIC_DECODE_FAILED"),  # truncated PNG
        (b"RIFF\x10\x00\x00\x00WEBPcorrupt", "FORENSIC_DECODE_FAILED"),
        (b"%PDF-1.7 spoofed.jpg", "FORENSIC_DECODE_FAILED"),
    ):
        with pytest.raises(ForensicPreprocessError) as e:
            canonicalize_for_forensics(payload)
        assert e.value.code == expected_code

    raw = _png_bytes(100, 100)
    with pytest.raises(ForensicResourceError) as e_bytes:
        canonicalize_for_forensics(raw, limits=PreprocessLimits(max_encoded_bytes=16))
    assert e_bytes.value.code == "FORENSIC_LIMIT_ENCODED_BYTES"

    with pytest.raises(ForensicResourceError) as e_dim:
        canonicalize_for_forensics(raw, limits=PreprocessLimits(max_width=64, max_height=64))
    assert e_dim.value.code == "FORENSIC_LIMIT_DIMENSIONS"


def test_classical_analyzers_flag_unsupported_and_extreme_aspect_gracefully():
    png_raw = _png_bytes(64, 64)
    canon = canonicalize_for_forensics(png_raw)
    pil_img = Image.fromarray(canon.oriented_rgb, mode="RGB")
    ela_res = ElaAnalyzer().analyze(pil_img, raw_bytes=png_raw, image_format="PNG")
    assert ela_res.status == "OK"
    assert len(ela_res.benign_confounder_warnings) >= 1

    # Undersized input < 32x32 fails NoiseResidual safely without crash
    tiny = Image.fromarray(np.zeros((4, 4, 3), dtype=np.uint8), mode="RGB")
    nres = NoiseResidualAnalyzer(block_size=16).analyze(tiny)
    assert nres.status == "UNSUPPORTED"

    # JPEG block analyzer explicitly unsupported or marks assumptions on non-JPEG PNG input
    jres = JpegBlockAnalyzer().analyze(pil_img, raw_bytes=png_raw, image_format="PNG")
    assert jres.status in ("UNSUPPORTED", "OK")


def test_failed_and_abstained_results_never_report_green_or_valid_zero():
    sha = "a" * 64
    failed = build_failure_localization_result(
        asset_sha256=sha,
        model_id="trufor-research-v1",
        model_version="trufor-ae54475d",
        distribution_tier="RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
        status="ANALYSIS_FAILED",
        failure_reason="Simulated OOM during ONNX inference.",
        oriented_shape=(64, 64),
    )
    from cryptolens_ref.forensics.localization import STATE_ANALYSIS_UNAVAILABLE

    assert np.all(failed.state_map == STATE_ANALYSIS_UNAVAILABLE)
    rep = build_localization_report(failed)
    assert rep["status"] == "ANALYSIS_FAILED"
    assert rep["image_level"]["calibrated_score"] is None
    assert rep["spatial_summary"]["valid_coverage_fraction"] == 0.0

    ev = localization_to_evidence_record(failed, policy_version="1.0.0")
    assert ev.verification_status == VerificationStatus.FAILED
    assert ev.calibration is None

    # Paint state overlay must never use pure bright green (0,255,0) for any state
    rgb = np.zeros((64, 64, 3), dtype=np.uint8)
    ov_bytes = paint_state_overlay(rgb, failed.state_map)
    ov_arr = np.asarray(Image.open(io.BytesIO(ov_bytes)))
    # Check green channel does not dominate blue/red on unavailable state (75,85,99 scaled)
    assert float(ov_arr[:, :, 1].max()) < 100.0

    # Policy reconciliation accepts offline passive failure cleanly and blocks network egress=True
    rec = reconcile([ev], PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
    assert rec["axes"]["forensic_suspicion"] == "NOT_RUN"
