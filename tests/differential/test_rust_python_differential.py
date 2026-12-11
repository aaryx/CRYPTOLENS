"""Differential test suite comparing native Rust cryptolens-fixtures vs Python cryptolens_ref (M02-T11)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.serialization import canonical_json, validate_report_dict

ROOT = Path(__file__).resolve().parents[2]
_EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_BIN = ROOT / "target" / "release" / _EXE_NAME
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / _EXE_NAME

ASSET = "sha256:" + "a" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="diff-oracle-1.0")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


def _mk(eid, cls, claim, vstat, tstat=TrustStatus.NOT_APPLICABLE, region=None, cal=None, attrs=None):
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="diff-fixture",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="0.92.5",
        calibration=cal,
        failure_reason="fail" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"analyzed_input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["Differential test record limitation."],
    )


def _run_rust_reconcile(records: list[EvidenceRecord], policy: PolicyConfig = POLICY) -> dict:
    assert RUST_BIN.exists(), f"Missing compiled Rust binary at {RUST_BIN}"
    with tempfile.TemporaryDirectory() as tmp:
        ev_path = Path(tmp) / "records.json"
        pol_path = Path(tmp) / "policy.json"
        ev_path.write_text(json.dumps([r.to_dict() for r in records]), encoding="utf-8")
        pol_path.write_text(json.dumps(policy.to_dict()), encoding="utf-8")
        proc = subprocess.run(
            [str(RUST_BIN), "reconcile-json", "--input", str(ev_path), "--policy", str(pol_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"Rust CLI failed: {proc.stderr}"
        return json.loads(proc.stdout)


DIFFERENTIAL_SCENARIOS = [
    ("D01_missing_provenance", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.manifest", VerificationStatus.ABSENT),
    ]),
    ("D02_verified_trusted_rev_checked", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"revocation_checked": True}),
        _mk("e3", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"digital_source_type": "digitalCapture"}),
    ]),
    ("D03_verified_offline_unchecked", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INDETERMINATE, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"revocation_checked": False}),
    ]),
    ("D04_valid_math_untrusted_signer", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INVALID, TrustStatus.UNTRUSTED),
    ]),
    ("D05_revoked_signer_invalid_provenance", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INVALID, TrustStatus.REVOKED),
    ]),
    ("D06_expired_without_tsa", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INVALID, TrustStatus.EXPIRED),
    ]),
    ("D07_broken_binding_vs_clean_passive_cf02", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.INVALID),
        _mk("e2", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.imdl", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.02, threshold_applied=0.5)),
    ]),
    ("D08_cf01_human_c2pa_vs_ai_watermark", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"revocation_checked": True}),
        _mk("e3", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"digital_source_type": "digitalCapture"}),
        _mk("e4", EvidenceClass.WATERMARK_OUTPUT, "wm.ai", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.99, empirical_fpr=1e-4), attrs={"watermark_kind": "ai_generated"}),
    ]),
    ("D09_cf03_valid_crypto_vs_elevated_passive", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"revocation_checked": True}),
        _mk("e3", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.trufor", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.89, threshold_applied=0.5)),
    ]),
    ("D10_cf04_spatial_vs_clean_passive", [
        _mk("e1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.INVALID, region=SubjectRegion(scope="TILE_SET", tile_coords=((1, 2),), reference_mode="FULL_LEAVES")),
        _mk("e2", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.trufor", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.05, threshold_applied=0.5)),
    ]),
    ("D11_root_only_spatial_broken_unlocalizable", [
        _mk("e1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.INVALID, region=SubjectRegion(scope="TILE_SET", reference_mode="ROOT_ONLY")),
    ]),
    ("D12_unsupported_algorithm", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.alg", VerificationStatus.UNSUPPORTED),
    ]),
    ("D13_malformed_manifest", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.manifest_parse", VerificationStatus.FAILED),
    ]),
    ("D14_remote_manifest_unavailable_abstain", [
        _mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.remote_manifest", VerificationStatus.UNAVAILABLE),
    ]),
    ("D15_operational_failure_pixel_bomb", [
        _mk("e1", EvidenceClass.OPERATIONAL_STATE, "media.bounds", VerificationStatus.FAILED),
    ]),
    ("D16_cf06_conflicting_spatial_abstains", [
        _mk("e1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "sp1", VerificationStatus.VALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
        _mk("e2", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "sp2", VerificationStatus.INVALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
    ]),
]


@pytest.mark.parametrize("name,records", DIFFERENTIAL_SCENARIOS, ids=[s[0] for s in DIFFERENTIAL_SCENARIOS])
def test_rust_and_python_reconciliation_exact_parity(name: str, records: list[EvidenceRecord]):
    py_rep = reconcile(records, POLICY)
    rs_rep = _run_rust_reconcile(records, POLICY)
    validate_report_dict(py_rep)
    validate_report_dict(rs_rep)

    assert py_rep["report_id"] == rs_rep["report_id"]
    assert py_rep["axes"] == rs_rep["axes"]
    assert py_rep["summary_labels"] == rs_rep["summary_labels"]
    assert py_rep["primary_summary"] == rs_rep["primary_summary"]
    assert py_rep["conflicts"] == rs_rep["conflicts"]
    assert py_rep["abstention"] == rs_rep["abstention"]
    assert py_rep["limitations"] == rs_rep["limitations"]


@settings(max_examples=20, deadline=None)
@given(st.permutations([0, 1, 2, 3]))
def test_differential_permutation_invariance_rust_vs_python(order: list[int]):
    recs = DIFFERENTIAL_SCENARIOS[7][1]  # CF-01 4-record complex set
    permuted = [recs[i] for i in order]
    py_rep = reconcile(permuted, POLICY)
    rs_rep = _run_rust_reconcile(permuted, POLICY)
    assert py_rep["axes"] == rs_rep["axes"]
    assert py_rep["primary_summary"] == rs_rep["primary_summary"]
    assert py_rep["report_id"] == rs_rep["report_id"]


def test_real_c2pa_fixtures_rust_verify_reports_validate_against_python_schema():
    assert RUST_BIN.exists()
    for rel in [
        "experiments/c2pa-feasibility/fixtures/01_unsigned.jpg",
        "experiments/c2pa-feasibility/fixtures/05_modified_signed.jpg",
        "experiments/c2pa-feasibility/fixtures/09_valid_sig_untrusted_signer.jpg",
    ]:
        proc = subprocess.run(
            [str(RUST_BIN), "verify", "--input", str(ROOT / rel)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        validate_report_dict(parsed["report"])
