"""CRYPTOLENS Mission 11 (BASTION) property-based, parser, model, and detector-semantics tests."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from hypothesis import given, settings, strategies as st
import jsonschema
import numpy as np
import pytest

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend, OfflineModelLockError
from cryptolens_ref.product import build_python_unified_audit_report
from cryptolens_ref.video.decoder import VideoDecoderError, VideoDecoderLimits, _validate_local_video_path
from cryptolens_ref.watermark.payload import (
    decode_bitstream_trustmark,
    decode_locator_payload,
    encode_bitstream_trustmark,
    encode_locator_payload,
)

ROOT = Path(__file__).resolve().parents[1]
AUDIT_V11_SCHEMA = json.loads((ROOT / "schemas" / "audit-report.v1.1.schema.json").read_text(encoding="utf-8"))
ALLOWED_DETECTOR_STATES = {
    "not_requested",
    "not_executed",
    "unsupported",
    "resource_limited",
    "model_unavailable",
    "execution_failed",
    "executed_no_detection",
    "executed_detected",
    "inconclusive",
    "authenticated_mismatch",
}


def _product_cli() -> Path:
    exe = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"
    rel = ROOT / "target" / "release" / exe
    dbg = ROOT / "target" / "debug" / exe
    return rel if rel.exists() else dbg


def test_v11_detector_semantics_and_schema_reject_ambiguous_states() -> None:
    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    signed_mp4 = ROOT / "experiments" / "video-fixtures" / "sample_signed_research_160x120.mp4"
    cli = _product_cli()

    r_img = subprocess.run([str(cli), "verify", str(clean_png), "--json"], capture_output=True, text=True, timeout=20)
    assert r_img.returncode == 0, r_img.stderr
    j_img = json.loads(r_img.stdout)
    jsonschema.validate(instance=j_img, schema=AUDIT_V11_SCHEMA)
    assert j_img["schema_version"] == "cryptolens.audit_report.v1.1"
    assert j_img["proactive_watermarks"]["status"] == "not_executed"
    assert j_img["proactive_watermarks"]["executed"] is False
    assert j_img["spatial_forensics"]["status"] == "not_requested"
    assert j_img["spatial_forensics"]["executed"] is False
    assert j_img["temporal_forensics"]["status"] == "unsupported"
    assert j_img["temporal_forensics"]["executed"] is False

    r_vid = subprocess.run([str(cli), "verify", str(signed_mp4), "--json"], capture_output=True, text=True, timeout=20)
    assert r_vid.returncode == 0, r_vid.stderr
    j_vid = json.loads(r_vid.stdout)
    jsonschema.validate(instance=j_vid, schema=AUDIT_V11_SCHEMA)
    assert j_vid["temporal_forensics"]["status"] == "not_executed"
    assert j_vid["temporal_forensics"]["executed"] is False
    assert j_vid["temporal_forensics"]["frame_coverage_ratio"] is None

    # Schema must strictly REJECT ambiguous 'missing' or missing 'executed' key on detector cards
    bad_card = json.loads(r_img.stdout)
    bad_card["proactive_watermarks"]["status"] = "missing"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_card, schema=AUDIT_V11_SCHEMA)

    bad_exec = json.loads(r_img.stdout)
    del bad_exec["spatial_forensics"]["executed"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_exec, schema=AUDIT_V11_SCHEMA)


@given(st.sampled_from(["http://evil.invalid/a.mp4", "https://evil.invalid/a.mp4", "rtmp://127.0.0.1/live", "file:///etc/passwd", "concat:a|b"]))
def test_hypothesis_forbidden_video_uris_always_rejected(uri: str) -> None:
    with pytest.raises(VideoDecoderError) as exc_info:
        _validate_local_video_path(Path(uri), VideoDecoderLimits())
    assert exc_info.value.code == "FORBIDDEN_URI_INPUT"


@given(
    locator_bytes=st.binary(min_size=6, max_size=6),
    namespace_id=st.integers(min_value=1, max_value=511),
)
@settings(max_examples=40, deadline=None)
def test_hypothesis_watermark_locator_roundtrip_or_fail_closed(locator_bytes: bytes, namespace_id: int) -> None:
    loc_hex = locator_bytes.hex()
    p = encode_locator_payload(1, namespace_id, loc_hex, ecc_schema_id=1)
    codeword = encode_bitstream_trustmark(p.raw_bitstring, ecc_schema_id=1)
    assert codeword.shape == (100,)
    parsed, valid, proto = decode_locator_payload(codeword)
    assert valid is True
    assert proto == 1
    assert parsed is not None
    assert parsed.locator_hex == loc_hex
    assert parsed.namespace_id == namespace_id


@given(
    noise_bits=st.lists(st.integers(min_value=0, max_value=1), min_size=100, max_size=100),
)
@settings(max_examples=50, deadline=None)
def test_hypothesis_wrong_version_watermark_bitstrings_never_crash(noise_bits: list[int]) -> None:
    arr = np.array(noise_bits, dtype=np.float32)
    recovered, ecc_ok, schema_id, flips = decode_bitstream_trustmark(arr)
    assert isinstance(recovered, str)
    assert isinstance(ecc_ok, bool)
    assert isinstance(schema_id, int)
    assert isinstance(flips, int)


def test_python_bridge_v11_cards_and_model_lock_escape_rejected(tmp_path: Path) -> None:
    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    py_rep = build_python_unified_audit_report(clean_png, profile="fast")
    jsonschema.validate(instance=py_rep, schema=AUDIT_V11_SCHEMA)
    for card in ("proactive_watermarks", "spatial_forensics", "temporal_forensics"):
        assert py_rep[card]["status"] in ALLOWED_DETECTOR_STATES
        assert isinstance(py_rep[card]["executed"], bool)

    evil_lock = tmp_path / "model-lock.json"
    for bad_rel in ("../outside.onnx", "models/../inside_dotdot.onnx", ""):
        evil_lock.write_text(
            json.dumps(
                {
                    "models": [
                        {
                            "model_id": "escape-test",
                            "local_path": bad_rel,
                            "sha256": "sha256:" + "0" * 64,
                            "distribution_tier": "PERMISSIVE_OSS",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        be = OfflineForensicOnnxBackend(project_root=tmp_path, lock_path=evil_lock, allow_research_models=False)
        be._entries = None
        with pytest.raises(OfflineModelLockError) as exc:
            be.verify_model_entry("escape-test")
        assert exc.value.code == "MODEL_PATH_TRAVERSAL"
