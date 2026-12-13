"""M08-T13 & M08-T15: Unit tests for bounded ONNX session controls, explicit unload, and sliding-window tiling."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pytest
from PIL import Image

from cryptolens_ref.forensics.backend import (
    ForensicInferenceError,
    OfflineForensicOnnxBackend,
)
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics

ROOT = Path(__file__).resolve().parents[1]


def _make_canon(w: int, h: int, tamper_box: tuple[int, int, int, int] | None = None):
    arr = np.full((h, w, 3), 120, dtype=np.uint8)
    if tamper_box is not None:
        y0, y1, x0, x1 = tamper_box
        arr[y0:y1, x0:x1] = [230, 40, 40]
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    return canonicalize_for_forensics(buf.getvalue())


def test_explicit_session_unload_reclaims_cached_handle() -> None:
    backend = OfflineForensicOnnxBackend(
        allow_research_models=True,
        intra_op_threads=2,
        enable_cpu_mem_arena=False,
        enable_mem_pattern=False,
        graph_optimization_level="all",
    )
    assert backend.unload_session("missing") is False
    backend._sessions["trufor-research-v1"] = MagicMock()
    assert backend.unload_session("trufor-research-v1") is True
    assert "trufor-research-v1" not in backend._sessions
    backend._sessions["a"] = MagicMock()
    backend._sessions["b"] = MagicMock()
    assert backend.unload_all() == 2
    assert len(backend._sessions) == 0


def test_tiled_trufor_detects_peripheral_tile_with_mock_session(tmp_path: Path) -> None:
    dummy_bytes = b"dummy-onnx-weights-for-tiling-unit-test"
    model_file = tmp_path / "dummy_trufor.onnx"
    model_file.write_bytes(dummy_bytes)
    lock_file = tmp_path / "model-lock.json"
    sha = hashlib.sha256(dummy_bytes).hexdigest()
    lock_file.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "model_id": "trufor-research-v1",
                        "upstream_commit": "0123456789abcdef",
                        "distribution_tier": "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
                        "local_path": "dummy_trufor.onnx",
                        "size_bytes": len(dummy_bytes),
                        "external_data_used": False,
                        "sha256": sha,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    backend = OfflineForensicOnnxBackend(
        project_root=tmp_path,
        lock_path=lock_file,
        allow_research_models=True,
    )

    def fake_run(_outs, feed):
        rgb = feed["rgb"]  # [1, 3, H, W], scaled / 256.0
        _, _, th, tw = rgb.shape
        # Flag tiles containing bright red corner tamper patch (red > 0.78)
        is_tampered_tile = bool(np.any(rgb[0, 0] > 0.78))
        loc = np.zeros((1, 2, th, tw), dtype=np.float32)
        if is_tampered_tile:
            # Mark high logit in spatial mask wherever red > 0.78
            mask = rgb[0, 0] > 0.78
            loc[0, 1, mask] = 6.0
            loc[0, 0, mask] = -6.0
            loc[0, 1, ~mask] = -4.0
            loc[0, 0, ~mask] = 4.0
            det = np.array([[5.0]], dtype=np.float32)
        else:
            loc[0, 1] = -4.0
            loc[0, 0] = 4.0
            det = np.array([[-4.0]], dtype=np.float32)
        conf = np.zeros((1, 1, th, tw), dtype=np.float32)
        return [loc, conf, det]

    mock_sess = MagicMock()
    mock_sess.run.side_effect = fake_run
    backend._sessions["trufor-research-v1"] = mock_sess

    # Peripheral tamper near top-left (32..96, 32..96) on 1280x960 image
    canon = _make_canon(1280, 960, tamper_box=(32, 96, 32, 96))
    out = backend.run_trufor_tiled(canon, tile_size=512, stride=384)
    assert out.extra_metrics["tiled"] is True
    assert out.extra_metrics["tile_count"] > 1
    assert out.anomaly_map.shape == (960, 1280)
    assert out.image_raw_score is not None and out.image_raw_score > 0.9
    assert float(np.mean(out.anomaly_map[40:90, 40:90])) > 0.9
    assert float(np.mean(out.anomaly_map[600:900, 700:1100])) < 0.05


def test_tiled_trufor_rejects_invalid_tile_geometry() -> None:
    backend = OfflineForensicOnnxBackend(allow_research_models=True)
    canon = _make_canon(640, 480)
    with pytest.raises(ForensicInferenceError) as exc1:
        backend.run_trufor_tiled(canon, tile_size=100, stride=64)
    assert exc1.value.code == "INVALID_TILE_CONFIG"
    with pytest.raises(ForensicInferenceError) as exc2:
        backend.run_trufor_tiled(canon, tile_size=512, stride=1024)
    assert exc2.value.code == "INVALID_TILE_CONFIG"
