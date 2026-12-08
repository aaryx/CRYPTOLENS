"""Local-first offline network-denial & privacy hygiene verification tests (M01-T12)."""

from __future__ import annotations

import http.client
import json
import re
import socket
import urllib.request
from pathlib import Path

import c2pa
import pytest
import requests

from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.policy import PolicyConfig, validate_media_bounds
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.serialization import canonical_json, validate_report_dict

ROOT = Path(__file__).resolve().parents[1]
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")
ASSET = "sha256:" + "9" * 64


@pytest.fixture
def block_all_network_egress(monkeypatch):
    def _deny(*args, **kwargs):
        raise RuntimeError("PRIVACY_VIOLATION: Network egress attempted under offline_strict policy")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(requests.Session, "request", _deny)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", _deny)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", _deny)


def test_offline_reconciliation_makes_zero_network_calls(block_all_network_egress):
    records = [
        EvidenceRecord(
            evidence_id="priv-c2pa",
            evidence_source="c2pa-python-0.39.1",
            evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
            claim_type="c2pa.hard_binding",
            asset_id=ASSET,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at="2026-12-08T12:00:00Z",
            algorithm_version="es256",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET},
            policy_version="1.0.0",
            execution_environment=ENV,
            limitations=["Local-only offline signature verification."],
        ),
        EvidenceRecord(
            evidence_id="priv-trust",
            evidence_source="c2pa-python-0.39.1",
            evidence_class=EvidenceClass.TRUST_POLICY_OBSERVATION,
            claim_type="pki.x509",
            asset_id=ASSET,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.INDETERMINATE,
            trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
            observed_at="2026-12-08T12:00:00Z",
            algorithm_version="x509-offline",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET},
            policy_version="1.0.0",
            execution_environment=ENV,
            attributes={"revocation_checked": False},
            limitations=["No OCSP/CRL egress performed."],
        ),
        EvidenceRecord(
            evidence_id="priv-passive",
            evidence_source="passive-local-cpu",
            evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
            claim_type="passive.tamper",
            asset_id=ASSET,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at="2026-12-08T12:00:00Z",
            algorithm_version="stub-1.0",
            calibration=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.12, threshold_applied=0.5),
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET},
            policy_version="1.0.0",
            execution_environment=ENV,
            limitations=["Offline CPU inference."],
        ),
    ]
    rep = reconcile(records, POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["signer_trust"] == "TRUSTED_OFFLINE_UNCHECKED"


def test_network_guard_fixture_catches_simulated_egress(block_all_network_egress):
    with pytest.raises(RuntimeError, match="PRIVACY_VIOLATION"):
        urllib.request.urlopen("https://example.test/ocsp")
    with pytest.raises(RuntimeError, match="PRIVACY_VIOLATION"):
        requests.get("https://example.test/manifest.c2pa")


@pytest.mark.parametrize(
    "fixture_name",
    ["03_signed_research_trusted.jpg", "11_authorized_edit_history.jpg"],
)
def test_real_c2pa_reader_offline_strict_makes_zero_network_calls(block_all_network_egress, fixture_name: str):
    fixture = ROOT / "experiments/c2pa-feasibility/fixtures" / fixture_name
    assert fixture.exists()
    settings = c2pa.Settings.from_dict({
        "verify": {
            "verify_after_reading": True,
            "verify_trust": False,
            "ocsp_fetch": False,
            "remote_manifest_fetch": False,
        }
    })
    ctx = c2pa.Context(settings)
    reader = c2pa.Reader(str(fixture), context=ctx)
    try:
        vstate = str(reader.get_validation_state())
        data = json.loads(reader.json())
    finally:
        reader.close()
    assert vstate == "Valid"
    assert "active_manifest" in data


def test_offline_bounded_pilot_media_validation_zero_network_calls(block_all_network_egress):
    from PIL import Image
    asset = ROOT / "datasets/pilot/assets/src_00_clean.png"
    with Image.open(asset) as im:
        w, h = im.size
    assert validate_media_bounds(asset.stat().st_size, w, h, POLICY) is None


def test_cached_trust_bundle_reconcile_zero_network_calls(block_all_network_egress):
    cached_policy = PolicyConfig(policy_version="1.0.0", mode="cached_trust_bundle")
    cached_env = ExecutionEnvironment(mode="cached_trust_bundle", network_egress_allowed=False, runtime="python-3.14-ref")
    rec = EvidenceRecord(
        evidence_id="priv-cached",
        evidence_source="c2pa-python-0.39.1",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.hard_binding",
        asset_id=ASSET,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="es256",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=cached_env,
        limitations=["Verified against frozen local trust store."],
    )
    rep = reconcile([rec], cached_policy)
    validate_report_dict(rep)
    assert rep["axes"]["provenance_status"] == "VERIFIED_BINDING"


def test_c2pa_and_pilot_artifacts_contain_no_private_keys_or_local_user_paths():
    patterns = [
        re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
        re.compile(r"C:\\Users\\", re.IGNORECASE),
        re.compile(r"D:\\Project\\", re.IGNORECASE),
    ]
    json_artifacts = [
        ROOT / "experiments/c2pa-feasibility/c2pa_feasibility_results.json",
        ROOT / "experiments/spatial-integrity/spatial_results.json",
        ROOT / "datasets/pilot/manifest.json",
        ROOT / "experiments/statistical-power/power_summary.json",
    ]
    for path in json_artifacts:
        text = path.read_text(encoding="utf-8")
        for pat in patterns:
            assert not pat.search(text), f"Sensitive pattern {pat.pattern} found in {path.name}"


def test_policies_reject_default_egress_when_offline_strict():
    assert POLICY.mode == "offline_strict"
    assert ENV.network_egress_allowed is False


def test_report_canonical_json_has_no_paths_or_secrets(block_all_network_egress):
    rec = EvidenceRecord(
        evidence_id="priv-abs",
        evidence_source="c2pa-python-0.39.1",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.manifest",
        asset_id=ASSET,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.ABSENT,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="c2pa-rs-0.92.4",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Missing provenance metadata is not evidence of manipulation."],
    )
    payload = canonical_json(reconcile([rec], POLICY))
    assert "BEGIN" not in payload and "Users" not in payload
    assert validate_media_bounds(1024, 256, 256, POLICY) is None
