"""Differential parity tests (Python vs Rust CLI reconcile-v2-json) for Mission 06 NEXUS (`M06-T13`)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema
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
from cryptolens_ref.fusion_v2 import reconcile_v2
from cryptolens_ref.policy import PolicyConfig

ROOT = Path(__file__).resolve().parents[2]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_BIN = ROOT / "target" / "release" / _EXE
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / _EXE

V2_SCHEMA = json.loads((ROOT / "schemas" / "claim-graph.v2.schema.json").read_text(encoding="utf-8"))
ASSET = "sha256:" + "e" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="m06-diff-2.0")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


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
        evidence_source="m06-diff-fixture",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-11T15:10:00Z",
        algorithm_version="2.0.0",
        calibration=cal,
        failure_reason="err" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["M06 parity fixture."],
    )


def _run_rust_v2(records: list[EvidenceRecord]) -> dict:
    assert RUST_BIN.exists(), f"Missing Rust binary {RUST_BIN}"
    with tempfile.TemporaryDirectory() as td:
        ev_p = Path(td) / "ev.json"
        pol_p = Path(td) / "pol.json"
        ev_p.write_text(json.dumps([r.to_dict() for r in records]), encoding="utf-8")
        pol_p.write_text(json.dumps(POLICY.to_dict()), encoding="utf-8")
        proc = subprocess.run(
            [str(RUST_BIN), "reconcile-v2-json", "--input", str(ev_p), "--policy", str(pol_p)],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        return json.loads(proc.stdout)


def _assert_v2_parity(records: list[EvidenceRecord]) -> dict:
    py = reconcile_v2(records, POLICY)
    rs = _run_rust_v2(records)
    jsonschema.validate(instance=py, schema=V2_SCHEMA)
    jsonschema.validate(instance=rs, schema=V2_SCHEMA)

    assert py["dependency_graph"] == rs["dependency_graph"]
    assert py["selective_decision"] == rs["selective_decision"]
    assert [(c["predicate"], c["belnap_state"], c["independent_support_count"], c["independent_oppose_count"], c["abstained_count"]) for c in py["claim_states"]] == [
        (c["predicate"], c["belnap_state"], c["independent_support_count"], c["independent_oppose_count"], c["abstained_count"]) for c in rs["claim_states"]
    ]
    assert [(d["rule_code"], d["discrepancy_class"], d["is_logical_contradiction"]) for d in py["discrepancies"]] == [
        (d["rule_code"], d["discrepancy_class"], d["is_logical_contradiction"]) for d in rs["discrepancies"]
    ]
    assert py["v1_compatibility_report"]["primary_summary"] == rs["v1_compatibility_report"]["primary_summary"]
    assert py["v1_compatibility_report"]["axes"] == rs["v1_compatibility_report"]["axes"]
    return py


def test_differential_v2_shared_manifest_chain():
    recs = [
        _mk("wm", EvidenceClass.WATERMARK_OUTPUT, "wm", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.9, empirical_fpr=0.001), attrs={"shared_manifest_id": "m1", "dependency_ids": []}),
        _mk("c2", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", VerificationStatus.VALID, attrs={"shared_manifest_id": "m1", "dependency_ids": ["wm"]}),
        _mk("tr", EvidenceClass.TRUST_POLICY_OBSERVATION, "tr", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, attrs={"shared_manifest_id": "m1", "dependency_ids": ["c2"]}),
    ]
    py = _assert_v2_parity(recs)
    assert py["selective_decision"]["decision"] == "VERIFIED_PROVENANCE"
    assert len(py["dependency_graph"]["collapsed_duplicate_evidence"]) == 2


def test_differential_v2_cf08_scope_difference_vs_cf01_formal_contradiction():
    recs_cf08 = [
        _mk("sp", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "sp", VerificationStatus.VALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
        _mk("pa", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "pa", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.88, threshold_applied=0.76), attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED"}),
    ]
    py8 = _assert_v2_parity(recs_cf08)
    assert py8["discrepancies"][0]["discrepancy_class"] == "SCOPE_DIFFERENCE_NON_CONTRADICTORY"

    recs_cf01 = [
        _mk("c2", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", VerificationStatus.VALID),
        _mk("tr", EvidenceClass.TRUST_POLICY_OBSERVATION, "tr", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        _mk("sa", EvidenceClass.SIGNER_ASSERTION, "dst", VerificationStatus.VALID, TrustStatus.SELF_ASSERTED, attrs={"digital_source_type": "digitalCapture"}),
        _mk("wm", EvidenceClass.WATERMARK_OUTPUT, "wm", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.95, empirical_fpr=0.001), attrs={"watermark_kind": "ai_generated"}),
    ]
    py1 = _assert_v2_parity(recs_cf01)
    assert py1["selective_decision"]["decision"] == "CONFLICTING_EVIDENCE"
    assert any(d["is_logical_contradiction"] for d in py1["discrepancies"])


def test_differential_v2_cycle_missing_dep_and_abstention_precedence():
    recs = [
        _mk("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", VerificationStatus.INVALID, attrs={"dependency_ids": ["p1"]}),
        _mk("p1", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "pa", VerificationStatus.INDETERMINATE, attrs={"dependency_ids": ["c1", "missing-id"]}),
    ]
    py = _assert_v2_parity(recs)
    # Must preserve HARD_BINDING_BROKEN instead of hiding behind ABSTAIN
    assert py["selective_decision"]["decision"] == "INVALID_PROVENANCE"
    assert py["dependency_graph"]["cycle_detected"] is True
    assert py["dependency_graph"]["missing_dependency_ids"] == ["missing-id"]


def test_differential_v2_untrusted_signer_vs_abstained_passive():
    recs = [
        _mk("c2", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", VerificationStatus.VALID),
        _mk("tr", EvidenceClass.TRUST_POLICY_OBSERVATION, "tr", VerificationStatus.VALID, TrustStatus.UNTRUSTED),
        _mk("pa", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "pa", VerificationStatus.INDETERMINATE),
    ]
    py = _assert_v2_parity(recs)
    assert py["selective_decision"]["decision"] == "UNTRUSTED_SIGNER"
    assert any(d["rule_code"] == "TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH" for d in py["discrepancies"])


def test_differential_v2_watermark_transplantation_and_binding_mismatch():
    recs_cf07 = [
        _mk("wm", EvidenceClass.WATERMARK_OUTPUT, "wm", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.91, empirical_fpr=0.001), attrs={"watermark_kind": "provenance", "watermark_state": "WATERMARK_PROVENANCE_CONFLICT"}),
        _mk("sp", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "sp", VerificationStatus.INVALID, region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="SUBSET_PROOFS")),
    ]
    py7 = _assert_v2_parity(recs_cf07)
    assert any(d["rule_code"] == "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH" for d in py7["discrepancies"])

    recs_cf09 = [
        _mk("wm", EvidenceClass.WATERMARK_OUTPUT, "wm", VerificationStatus.INVALID, attrs={"watermark_state": "CURRENT_ASSET_BINDING_MISMATCH"}),
        _mk("pa", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "pa", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.10, threshold_applied=0.76)),
    ]
    py9 = _assert_v2_parity(recs_cf09)
    assert any(d["rule_code"] == "CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE" for d in py9["discrepancies"])


_CASEBOOK = json.loads((ROOT / "experiments" / "hybrid-fusion" / "adversarial_casebook_m06.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("scenario", _CASEBOOK["scenarios"], ids=lambda s: s["scenario_id"])
def test_differential_v2_casebook_full_parity(scenario):
    sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion"))
    from build_adversarial_casebook import evidence_record_from_dict

    recs = [evidence_record_from_dict(d) for d in scenario["records"]]
    _assert_v2_parity(recs)
