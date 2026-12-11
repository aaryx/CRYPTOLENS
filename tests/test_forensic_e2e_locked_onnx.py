"""End-to-end integration tests exercising real SHA-256 locked ONNX models offline (M05-T03, T06, T08, T09)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import jsonschema
import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.evidence import VerificationStatus
from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend, OfflineModelLockError
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization, paint_state_overlay
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.forensics.reporting import build_localization_report, localization_to_evidence_record
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile

ROOT = Path(__file__).resolve().parents[1]
TRUFOR_ONNX = ROOT / "models" / "forensics" / "trufor_research_v1.onnx"
SAFIRE_ENC = ROOT / "models" / "forensics" / "safire_encoder_v1.onnx"
LOC_SCHEMA = json.loads((ROOT / "schemas" / "forensic-localization.v1.schema.json").read_text(encoding="utf-8"))
CAL_PNG = ROOT / "datasets" / "forensics" / "assets"


def _sample_asset_bytes(name_substr: str) -> bytes:
    matches = sorted(CAL_PNG.rglob(f"*{name_substr}*"))
    assert matches, f"No sample asset matching {name_substr!r} in {CAL_PNG}"
    return matches[0].read_bytes()


def test_default_backend_blocks_research_only_trufor_even_when_artifact_present():
    if not TRUFOR_ONNX.exists():
        pytest.skip("trufor_research_v1.onnx not provisioned")
    backend = OfflineForensicOnnxBackend(allow_research_models=False)
    canon = canonicalize_for_forensics(_sample_asset_bytes("fsrc_00_astronaut_authentic"))
    with pytest.raises(OfflineModelLockError) as exc:
        backend.run_trufor(canon)
    assert exc.value.code == "RESEARCH_ONLY_LICENSE_BLOCKED"


def test_real_trufor_onnx_runs_offline_and_produces_genuine_reliability_map():
    if not TRUFOR_ONNX.exists():
        pytest.skip("trufor_research_v1.onnx not provisioned")
    backend = OfflineForensicOnnxBackend(allow_research_models=True)
    # Test on real manipulated splice sample from calibration split
    canon = canonicalize_for_forensics(_sample_asset_bytes("fsrc_00_astronaut_splice_q60"))
    raw = backend.run_trufor(canon, align=32)
    assert raw.model_id == "trufor-research-v1"
    assert raw.has_learned_reliability is True
    assert raw.anomaly_map.shape == canon.oriented_shape
    assert raw.reliability_map is not None and raw.reliability_map.shape == canon.oriented_shape
    assert np.all(np.isfinite(raw.anomaly_map))
    assert np.all(np.isfinite(raw.reliability_map))
    assert 0.0 <= float(raw.image_raw_score) <= 1.0

    loc = analyze_passive_localization(canon, raw, LocalizationPolicyConfig())
    report = build_localization_report(loc, mode="offline_strict")
    jsonschema.validate(instance=report, schema=LOC_SCHEMA)
    assert "CRYPTOGRAPHIC_REFERENCE_MISMATCH" not in json.dumps(report)

    ev = localization_to_evidence_record(loc, policy_version="1.0.0")
    rec = reconcile([ev], PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
    assert rec["axes"]["forensic_suspicion"] in ("ELEVATED_ANOMALY_CALIBRATED", "LOW_ANOMALY", "DEGRADED_OR_OOD_ABSTAINED")


def test_real_safire_permissive_onnx_runs_without_research_opt_in():
    if not SAFIRE_ENC.exists():
        pytest.skip("safire_encoder_v1.onnx not provisioned")
    # Strict OSS permissive tier requires NO research opt-in
    backend = OfflineForensicOnnxBackend(allow_research_models=False)
    canon = canonicalize_for_forensics(_sample_asset_bytes("fsrc_00_astronaut_authentic"))
    raw = backend.run_safire_binary(canon, grid_side=4)
    assert raw.model_id == "safire-vit-b-adaptor-v1"
    assert raw.distribution_tier == "PERMISSIVE_OPTIONAL_PLUGIN"
    assert raw.has_learned_reliability is False
    assert raw.anomaly_map.shape == canon.oriented_shape
    assert np.all(np.isfinite(raw.anomaly_map))

    loc = analyze_passive_localization(canon, raw, LocalizationPolicyConfig())
    rep = build_localization_report(loc, mode="offline_strict")
    jsonschema.validate(instance=rep, schema=LOC_SCHEMA)
    ov = paint_state_overlay(canon.oriented_rgb, loc.state_map)
    assert ov.startswith(b"\x89PNG")
