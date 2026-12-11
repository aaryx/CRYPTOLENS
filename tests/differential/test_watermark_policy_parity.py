"""Rust vs Python differential parity tests for Hybrid Watermark + C2PA + Spatial Reconciliation (`M04-T14`, `M04-T16`)."""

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
ASSET = "sha256:" + "a" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="wm-diff-1.0")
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


def _mk(eid, cls, claim, vstat, tstat=TrustStatus.NOT_APPLICABLE, region=None, cal=None, attrs=None):
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="wm-diff-fixture",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-09T14:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason="err" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["Watermark policy parity fixture."],
    )


CASES = [
    ("DWM-01_scen_A_c2pa_valid_and_matching_wm", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"declared_soft_binding_locator": "112233445566"}),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "RECOVERED_PROVENANCE_VALIDATED", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-02_scen_B_locator_mismatch_cf07", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"declared_soft_binding_locator": "112233445566"}),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "WATERMARK_DETECTED", "watermark_kind": "provenance_locator", "locator_hex": "deadbeefcafe"}),
    ]),
    ("DWM-03_scen_C_missing_c2pa_unresolved", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "IDENTIFIER_UNRESOLVED", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-04_scen_D_missing_c2pa_recovered_hist", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "RECOVERED_PROVENANCE_VALIDATED", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-05_scen_E_current_binding_broken_cf02", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "CURRENT_ASSET_BINDING_MISMATCH", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-06_scen_F_untrusted_recovered_wm", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.UNTRUSTED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "REFERENCE_RECORD_UNTRUSTED", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-07_scen_G_wm_absent_c2pa_valid", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.detection", VerificationStatus.ABSENT, attrs={"watermark_state": "WATERMARK_NOT_DETECTED"}),
    ]),
    ("DWM-08_scen_H_ambiguous_wm_lookup", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "IDENTIFIER_AMBIGUOUS", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-09_scen_I_spatial_mismatch_plus_wm", [
        _mk("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle_proof", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="FULL_LEAVES")),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_state": "RECOVERED_PROVENANCE_VALIDATED", "watermark_kind": "provenance_locator", "locator_hex": "112233445566"}),
    ]),
    ("DWM-10_scen_J_failed_wm_preserves_c2pa", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.detection", VerificationStatus.FAILED, attrs={"watermark_state": "WATERMARK_ANALYSIS_UNAVAILABLE"}),
    ]),
    ("DWM-11_scen_K_declared_ai_c2pa_plus_ai_wm", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"declared_soft_binding_locator": "aaaa1111bbbb"}),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("s1", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions.digital_source_type", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"digital_source_type": "trainedAlgorithmicMedia"}),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_kind": "ai_generated", "watermark_state": "WATERMARK_DETECTED", "locator_hex": "aaaa1111bbbb"}),
    ]),
    ("DWM-12_cf01_human_c2pa_vs_ai_wm", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("c2", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.trust_policy", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("s1", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions.digital_source_type", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"digital_source_type": "digitalCapture"}),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, cal=CalibrationInfo(False, True, empirical_fpr=0.0), attrs={"watermark_kind": "ai_generated", "watermark_state": "WATERMARK_DETECTED"}),
    ]),
    ("DWM-13_wm_provenance_conflict_explicit_attr", [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.asset_binding", VerificationStatus.ABSENT),
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.INVALID, TrustStatus.UNTRUSTED, attrs={"watermark_state": "WATERMARK_PROVENANCE_CONFLICT"}),
    ]),
    ("DWM-14_high_fpr_wm_downgraded_abstain_if_alone", [
        _mk("w1", EvidenceClass.WATERMARK_OUTPUT, "watermark.soft_binding", VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, cal=CalibrationInfo(False, True, empirical_fpr=0.25), attrs={"watermark_kind": "provenance_locator"}),
    ]),
]


@pytest.mark.parametrize("case_id,records", CASES, ids=[c[0] for c in CASES])
def test_rust_python_watermark_policy_parity(case_id: str, records: list[EvidenceRecord]):
    py_rep = reconcile(records, POLICY)
    validate_report_dict(py_rep)
    rs_rep = _run_rust_reconcile(records, POLICY)
    validate_report_dict(rs_rep)

    assert py_rep["primary_summary"] == rs_rep["primary_summary"], f"{case_id} primary mismatch"
    assert py_rep["summary_labels"] == rs_rep["summary_labels"], f"{case_id} labels mismatch"
    assert py_rep["axes"] == rs_rep["axes"], f"{case_id} axes mismatch"
    assert [c["conflict_code"] for c in py_rep["conflicts"]] == [
        c["conflict_code"] for c in rs_rep["conflicts"]
    ], f"{case_id} conflicts mismatch"
    assert py_rep["abstention"] == rs_rep["abstention"], f"{case_id} abstention mismatch"
