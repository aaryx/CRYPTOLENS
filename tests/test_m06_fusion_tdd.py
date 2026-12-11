"""TDD test suite for Mission 06: NEXUS formal claim ontology, dependency graph,
Belnap paraconsistent evaluation, discrepancy taxonomy v2, and selective abstention.
"""

from __future__ import annotations

import json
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
from cryptolens_ref.fusion_v2 import BelnapState, Predicate, reconcile_v2
from cryptolens_ref.policy import PolicyConfig

ROOT = Path(__file__).resolve().parents[1]
V2_SCHEMA = json.loads((ROOT / "schemas" / "claim-graph.v2.schema.json").read_text(encoding="utf-8"))
ASSET = "sha256:" + "c" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="m06-nexus-2.0")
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
        evidence_source="m06-tdd",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-11T15:00:00Z",
        algorithm_version="2.0.0",
        calibration=cal,
        failure_reason="err" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["M06 NEXUS TDD fixture."],
    )


def test_dependency_graph_collapses_shared_manifest_corroboration():
    """WM locator -> C2PA manifest -> embedded spatial root MUST count as 1 independent group, not 3."""
    wm = _mk(
        "wm-01",
        EvidenceClass.WATERMARK_OUTPUT,
        "watermark_locator",
        VerificationStatus.VALID,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.92, empirical_fpr=0.001),
        attrs={"watermark_kind": "provenance", "shared_manifest_id": "manifest-abc", "dependency_ids": []},
    )
    c2pa = _mk(
        "c2pa-01",
        EvidenceClass.CRYPTOGRAPHIC_FACT,
        "hard_binding",
        VerificationStatus.VALID,
        attrs={"shared_manifest_id": "manifest-abc", "dependency_ids": ["wm-01"]},
    )
    trust = _mk(
        "trust-01",
        EvidenceClass.TRUST_POLICY_OBSERVATION,
        "signer_trust",
        VerificationStatus.VALID,
        TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
        attrs={"shared_manifest_id": "manifest-abc", "dependency_ids": ["c2pa-01"]},
    )
    spatial = _mk(
        "sp-01",
        EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        "spatial_merkle",
        VerificationStatus.VALID,
        region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES"),
        attrs={"shared_manifest_id": "manifest-abc", "dependency_ids": ["c2pa-01"]},
    )

    rep = reconcile_v2([wm, c2pa, trust, spatial], POLICY)
    jsonschema.validate(instance=rep, schema=V2_SCHEMA)

    dg = rep["dependency_graph"]
    assert dg["cycle_detected"] is False
    assert dg["missing_dependency_ids"] == []
    assert "manifest-abc" in dg["shared_ancestor_groups"]
    assert len(dg["collapsed_duplicate_evidence"]) >= 3


def test_dependency_cycle_and_missing_dependency_flag_op01_and_prevent_trusted_verdict():
    c1 = _mk(
        "e1",
        EvidenceClass.CRYPTOGRAPHIC_FACT,
        "hard_binding",
        VerificationStatus.VALID,
        attrs={"dependency_ids": ["e2"]},
    )
    c2 = _mk(
        "e2",
        EvidenceClass.TRUST_POLICY_OBSERVATION,
        "signer_trust",
        VerificationStatus.VALID,
        TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
        attrs={"dependency_ids": ["e1", "ghost-parent"]},
    )

    rep = reconcile_v2([c1, c2], POLICY)
    jsonschema.validate(instance=rep, schema=V2_SCHEMA)
    assert rep["dependency_graph"]["cycle_detected"] is True
    assert "ghost-parent" in rep["dependency_graph"]["missing_dependency_ids"]
    assert any(d["rule_code"] == "OP-01_CYCLIC_OR_MISSING_DEPENDENCY" for d in rep["discrepancies"])
    assert rep["selective_decision"]["decision"] == "ABSTAIN"


def test_belnap_non_explosion_and_absent_neutrality():
    """Missing C2PA yields NEITHER; local passive disagreement yields BOTH without breaking unaffected claims."""
    absent_c2pa = _mk("c2pa-abs", EvidenceClass.CRYPTOGRAPHIC_FACT, "hard_binding", VerificationStatus.ABSENT)
    # Contradictory statistical passive detectors -> BOTH on PASSIVE_VISUAL_ANOMALY, clean elsewhere
    p_hi = _mk(
        "p-trufor",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "passive_localization",
        VerificationStatus.VALID,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.91, threshold_applied=0.76),
        attrs={"model_family": "trufor", "localization_status": "PASSIVE_ANOMALY_OBSERVED"},
    )
    p_lo = _mk(
        "p-ela",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "passive_localization",
        VerificationStatus.VALID,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.12, threshold_applied=0.61),
        attrs={"model_family": "ela", "localization_status": "PASSIVE_WITHIN_BASELINE"},
    )

    rep = reconcile_v2([absent_c2pa, p_hi, p_lo], POLICY)
    jsonschema.validate(instance=rep, schema=V2_SCHEMA)

    states = {c["predicate"]: c for c in rep["claim_states"]}
    assert states[Predicate.CURRENT_HARD_BINDING_INTACT.value]["belnap_state"] == BelnapState.NEITHER.value
    assert states[Predicate.PASSIVE_VISUAL_ANOMALY.value]["belnap_state"] == BelnapState.BOTH_SUPPORTED_AND_OPPOSED.value
    assert any(d["rule_code"] == "CF-06_CONFLICTING_PASSIVE_DETECTORS" and not d["is_logical_contradiction"] for d in rep["discrepancies"])


def test_discrepancy_taxonomy_separates_cf08_scope_difference_from_cf01_cf07_contradictions():
    sp_intact = _mk(
        "sp-intact",
        EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        "spatial_merkle",
        VerificationStatus.VALID,
        region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES"),
    )
    p_anom = _mk(
        "p-anom",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "passive_localization",
        VerificationStatus.VALID,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.88, threshold_applied=0.76),
        attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED"},
    )

    rep_cf08 = reconcile_v2([sp_intact, p_anom], POLICY)
    jsonschema.validate(instance=rep_cf08, schema=V2_SCHEMA)
    cf08 = [d for d in rep_cf08["discrepancies"] if d["rule_code"] == "CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY"]
    assert len(cf08) == 1
    assert cf08[0]["discrepancy_class"] == "SCOPE_DIFFERENCE_NON_CONTRADICTORY"
    assert cf08[0]["is_logical_contradiction"] is False

    # Formal contradiction CF-01: Valid trusted human C2PA vs calibrated AI watermark
    c2pa_ok = _mk("c2pa-ok", EvidenceClass.CRYPTOGRAPHIC_FACT, "hard_binding", VerificationStatus.VALID)
    trust_ok = _mk(
        "trust-ok",
        EvidenceClass.TRUST_POLICY_OBSERVATION,
        "signer_trust",
        VerificationStatus.VALID,
        TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
    )
    human = _mk(
        "human-assert",
        EvidenceClass.SIGNER_ASSERTION,
        "digital_source_type",
        VerificationStatus.VALID,
        TrustStatus.SELF_ASSERTED,
        attrs={"digital_source_type": "digitalCapture"},
    )
    ai_wm = _mk(
        "ai-wm",
        EvidenceClass.WATERMARK_OUTPUT,
        "watermark_locator",
        VerificationStatus.VALID,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.95, empirical_fpr=0.001),
        attrs={"watermark_kind": "ai_generated"},
    )
    rep_cf01 = reconcile_v2([c2pa_ok, trust_ok, human, ai_wm], POLICY)
    cf01 = [d for d in rep_cf01["discrepancies"] if d["rule_code"] == "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK"]
    assert len(cf01) == 1
    assert cf01[0]["discrepancy_class"] == "FORMAL_CONTRADICTION"
    assert cf01[0]["is_logical_contradiction"] is True


def test_selective_abstention_never_conceals_cryptographic_or_spatial_violation():
    """Even when passive model abstains with INDETERMINATE/low reliability, broken hard binding MUST surface."""
    c2pa_bad = _mk("c2pa-bad", EvidenceClass.CRYPTOGRAPHIC_FACT, "hard_binding", VerificationStatus.INVALID)
    p_abst = _mk(
        "p-abst",
        EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        "passive_localization",
        VerificationStatus.INDETERMINATE,
        cal=CalibrationInfo(is_probabilistic=True, calibrated=False, score=0.50),
        attrs={"abstention_reason": "LOW_LEARNED_RELIABILITY"},
    )
    rep = reconcile_v2([c2pa_bad, p_abst], POLICY)
    jsonschema.validate(instance=rep, schema=V2_SCHEMA)
    sd = rep["selective_decision"]
    assert sd["decision"] == "INVALID_PROVENANCE"
    assert sd["abstention_triggered"] is False
    assert "HARD_BINDING_BROKEN" in sd["established_integrity_violations_preserved"]

    # Contrast: NO_PROVENANCE + INDETERMINATE passive -> ABSTAIN cleanly while keeping passive observation
    c2pa_abs = _mk("c2pa-abs", EvidenceClass.CRYPTOGRAPHIC_FACT, "hard_binding", VerificationStatus.ABSENT)
    rep_abs = reconcile_v2([c2pa_abs, p_abst], POLICY)
    assert rep_abs["selective_decision"]["decision"] == "ABSTAIN"
    assert rep_abs["selective_decision"]["abstention_triggered"] is True
    assert "PASSIVE_ABSTAINED_OR_UNRELIABLE" in rep_abs["selective_decision"]["abstention_reasons"]


def test_reconcile_v2_permutation_invariant():
    recs = [
        _mk("a-c2pa", EvidenceClass.CRYPTOGRAPHIC_FACT, "hard_binding", VerificationStatus.ABSENT),
        _mk("b-sp", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial", VerificationStatus.VALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
        _mk("c-pas", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive", VerificationStatus.VALID, cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.20, threshold_applied=0.76)),
    ]
    assert reconcile_v2(recs, POLICY) == reconcile_v2(list(reversed(recs)), POLICY)
