"""Differential parity tests (Python vs Rust CLI) for Four-Signal Reconciliation (M05-T14)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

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
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.serialization import validate_report_dict

ROOT = Path(__file__).resolve().parents[2]
_EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_BIN = ROOT / "target" / "release" / _EXE_NAME
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / _EXE_NAME
ASSET = "sha256:" + "b" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="m05-four-signal-1.0")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


def _run_rust_reconcile(records: list[EvidenceRecord], policy: PolicyConfig = POLICY) -> dict:
    assert RUST_BIN.exists(), f"Missing compiled release binary {RUST_BIN}"
    with tempfile.TemporaryDirectory() as td:
        ev_path = Path(td) / "records.json"
        pol_path = Path(td) / "policy.json"
        ev_path.write_text(json.dumps([r.to_dict() for r in records]), encoding="utf-8")
        pol_path.write_text(json.dumps(policy.to_dict()), encoding="utf-8")
        proc = subprocess.run(
            [str(RUST_BIN), "reconcile-json", "--input", str(ev_path), "--policy", str(pol_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        return json.loads(proc.stdout)


def _mk(
    eid: str,
    cls: EvidenceClass,
    claim: str,
    vstat: VerificationStatus,
    tstat: TrustStatus = TrustStatus.NOT_APPLICABLE,
    *,
    region: SubjectRegion | None = None,
    cal: CalibrationInfo | None = None,
    attrs: dict | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="four-signal-fixture",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-11T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason="err" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["Four-signal parity fixture."],
    )


def _passive(eid: str, score: float, threshold: float = 0.50, status: VerificationStatus = VerificationStatus.VALID, loc_status: str | None = None):
    attrs = {}
    if loc_status is not None:
        attrs["localization_status"] = loc_status
    return _mk(
        eid,
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "passive_tamper_localization",
        status,
        TrustStatus.NOT_APPLICABLE,
        region=SubjectRegion(scope="PIXEL_MASK"),
        cal=CalibrationInfo(True, True, score=score, ece=0.04, empirical_fpr=0.05, threshold_applied=threshold, calibration_method="platt_l2"),
        attrs=attrs,
    )


FOUR_SIGNAL_CASES = [
    ("FS-01_all_clean_trusted_c2pa_spatial_wm_passive_low", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"declared_soft_binding_locator": "aabbccddeeff"}),
        _mk("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "merkle.tile_verification", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="FULL_LEAVES")),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "RECOVERED_PROVENANCE_VALIDATED", "watermark_kind": "provenance_locator", "locator_hex": "aabbccddeeff"}),
        _passive("p1", 0.12),
    ]),
    ("FS-02_valid_c2pa_and_spatial_vs_passive_false_positive_cf03_cf08", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "merkle.tile_verification", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="FULL_LEAVES")),
        _passive("p1", 0.89),
    ]),
    ("FS-03_stripped_c2pa_spatial_intact_vs_passive_anomaly_cf08", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "merkle.tile_verification", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="FULL_LEAVES")),
        _passive("p1", 0.85),
    ]),
    ("FS-04_stripped_c2pa_spatial_violation_plus_clean_passive_cf04", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "merkle.tile_verification", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((1, 1),), reference_mode="SUBSET_PROOFS")),
        _passive("p1", 0.10),
    ]),
    ("FS-05_stripped_c2pa_spatial_violation_plus_passive_abstain", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "merkle.tile_verification", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 1),), reference_mode="SUBSET_PROOFS")),
        _passive("p1", 0.48, status=VerificationStatus.INDETERMINATE),
    ]),
    ("FS-06_broken_c2pa_binding_vs_clean_passive_cf02", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _passive("p1", 0.05),
    ]),
    ("FS-07_wm_transplanted_binding_mismatch_vs_clean_passive_cf09", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "CURRENT_ASSET_BINDING_MISMATCH", "watermark_kind": "provenance_locator", "locator_hex": "111122223333"}),
        _passive("p1", 0.15),
    ]),
    ("FS-08_no_provenance_elevated_passive_only", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _passive("p1", 0.87),
    ]),
    ("FS-09_no_provenance_low_passive_only", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _passive("p1", 0.14),
    ]),
    ("FS-10_no_provenance_localized_passive_below_global_scalar", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _passive("p1", 0.42, threshold=0.50, loc_status="PASSIVE_ANOMALY_OBSERVED"),
    ]),
    ("FS-11_disagreeing_classical_and_neural_passive_cf06", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _passive("p1", 0.91),
        _passive("p2", 0.11),
    ]),
    ("FS-12_no_provenance_passive_abstain_low_reliability", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _passive("p1", 0.49, status=VerificationStatus.INDETERMINATE),
    ]),
    ("FS-13_passive_model_failed_with_valid_c2pa", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive_tamper_localization", VerificationStatus.FAILED),
    ]),
    ("FS-14_operational_failure_beats_passive_anomaly", [
        _mk("o1", EvidenceClass.OPERATIONAL_STATE, "ingest.decode", VerificationStatus.FAILED),
        _passive("p1", 0.99),
    ]),
    ("FS-15_c2pa_human_vs_ai_watermark_plus_elevated_passive", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("a1", EvidenceClass.SIGNER_ASSERTION, "c2pa.digital_source_type", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"digital_source_type": "digitalCapture"}),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.ai_detection", VerificationStatus.VALID, TrustStatus.NOT_APPLICABLE, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_kind": "ai_generated"}),
        _passive("p1", 0.78),
    ]),
]


@pytest.mark.parametrize("name,records", FOUR_SIGNAL_CASES, ids=[c[0] for c in FOUR_SIGNAL_CASES])
def test_four_signal_rust_python_parity(name: str, records: list[EvidenceRecord]):
    py_rep = reconcile(records, POLICY)
    validate_report_dict(py_rep)
    rs_rep = _run_rust_reconcile(records, POLICY)

    assert py_rep["primary_summary"] == rs_rep["primary_summary"], f"{name}: primary_summary mismatch"
    assert set(py_rep["summary_labels"]) == set(rs_rep["summary_labels"]), f"{name}: summary_labels mismatch"
    assert py_rep["axes"] == rs_rep["axes"], f"{name}: axes mismatch"
    assert py_rep["abstention"]["abstained"] == rs_rep["abstention"]["abstained"], f"{name}: abstention mismatch"
    assert [c["conflict_code"] for c in py_rep["conflicts"]] == [
        c["conflict_code"] for c in rs_rep["conflicts"]
    ], f"{name}: conflicts mismatch"
