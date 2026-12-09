import pytest
from hypothesis import given, strategies as st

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

ASSET = "sha256:" + "b" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


def mk(eid, cls, claim, vstat, tstat=TrustStatus.NOT_APPLICABLE, region=None, cal=None, attrs=None, src="test-mod"):
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source=src,
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-08T10:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason="fail" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs or {},
        limitations=["Research test limitation."],
    )


def test_missing_provenance_is_not_manipulation():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.manifest", VerificationStatus.ABSENT),
        mk("e2", EvidenceClass.WATERMARK_OUTPUT, "wm.detect", VerificationStatus.ABSENT),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["provenance_status"] == "NO_PROVENANCE"
    assert "NO_PROVENANCE" in rep["summary_labels"]
    assert "INVALID_PROVENANCE" not in rep["summary_labels"]
    assert "MANIPULATION_SUSPECTED" not in rep["summary_labels"]
    assert "authenticity_percentage" not in rep


def test_valid_c2pa_and_declared_ai_is_not_conflicting():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
        mk("e3", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"digital_source_type": "trainedAlgorithmicMedia"}),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["primary_summary"] == "VERIFIED_PROVENANCE"
    assert rep["conflicts"] == []


def test_integrity_clash_c2pa_human_vs_ai_watermark_preserved():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
        mk("e3", EvidenceClass.SIGNER_ASSERTION, "c2pa.actions", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"digital_source_type": "digitalCapture"}),
        mk("e4", EvidenceClass.WATERMARK_OUTPUT, "wm.ai_origin", VerificationStatus.VALID, TrustStatus.NOT_APPLICABLE,
           cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.98, empirical_fpr=1e-4),
           attrs={"watermark_kind": "ai_generated"}),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["primary_summary"] == "CONFLICTING_EVIDENCE"
    assert any(c["conflict_code"] == "CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK" for c in rep["conflicts"])


def test_crypto_broken_cannot_be_diluted_by_clean_passive_and_wm():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.INVALID),
        mk("e2", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.imdl", VerificationStatus.VALID,
           cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.01, threshold_applied=0.5)),
        mk("e3", EvidenceClass.WATERMARK_OUTPUT, "wm.provenance", VerificationStatus.VALID,
           cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.99, empirical_fpr=1e-4),
           attrs={"watermark_kind": "provenance_id"}),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["content_integrity"] == "HARD_BINDING_BROKEN"
    assert rep["primary_summary"] == "INVALID_PROVENANCE"
    assert "CONFLICTING_EVIDENCE" in rep["summary_labels"]


def test_valid_math_untrusted_signer_never_verified_provenance():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INVALID, TrustStatus.UNTRUSTED),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["signer_trust"] == "UNTRUSTED_SIGNER"
    assert rep["primary_summary"] == "UNTRUSTED_SIGNER"
    assert "VERIFIED_PROVENANCE" not in rep["summary_labels"]


def test_offline_revocation_never_upgraded_to_checked():
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.INDETERMINATE, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["signer_trust"] == "TRUSTED_OFFLINE_UNCHECKED"
    assert any("offline" in lim.lower() for lim in rep["limitations"])


def test_root_only_spatial_violation_marked_unlocalizable():
    rep = reconcile([
        mk("e1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.INVALID,
           region=SubjectRegion(scope="TILE_SET", reference_mode="ROOT_ONLY")),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["spatial_proof"] == "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
    assert rep["primary_summary"] == "SPATIAL_INTEGRITY_VIOLATION"


def test_duplicate_ids_and_mismatched_assets_fail_closed():
    e1 = mk("dup", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.manifest", VerificationStatus.ABSENT)
    e2 = mk("dup", EvidenceClass.WATERMARK_OUTPUT, "wm", VerificationStatus.ABSENT)
    with pytest.raises(ValueError):
        reconcile([e1, e2], POLICY)

    from dataclasses import replace
    e3 = replace(e1, evidence_id="other", asset_id="sha256:" + "c" * 64)
    with pytest.raises(ValueError):
        reconcile([e1, e3], POLICY)


@given(st.permutations([0, 1, 2, 3]))
def test_permutation_invariance(order):
    records = [
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        mk("e3", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.imdl", VerificationStatus.VALID,
           cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.82, threshold_applied=0.5)),
        mk("e4", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.VALID,
           region=SubjectRegion(scope="TILE_SET", reference_mode="FULL_LEAVES")),
    ]
    base = reconcile(records, POLICY)
    perm = reconcile([records[i] for i in order], POLICY)
    assert base["axes"] == perm["axes"]
    assert base["summary_labels"] == perm["summary_labels"]
    assert base["primary_summary"] == perm["primary_summary"]
    assert base["conflicts"] == perm["conflicts"]
    assert base["abstention"] == perm["abstention"]


def test_uncalibrated_watermark_and_historical_ingredient_failure_trace():
    # Cover valid watermark without empirical_fpr (branch 43->45) and ancestor failure trace
    rep = reconcile([
        mk("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        mk("e2", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED),
        mk("e3", EvidenceClass.SIGNER_ASSERTION, "c2pa.ingredient_history_validation", VerificationStatus.INVALID),
        mk("e4", EvidenceClass.WATERMARK_OUTPUT, "wm.provenance", VerificationStatus.VALID, attrs={"watermark_kind": "provenance_id"}),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["primary_summary"] == "VERIFIED_PROVENANCE"
    assert rep["axes"]["watermark_evidence"] == "PROVENANCE_WATERMARK_DETECTED"
    assert any("c2pa.ingredient_history_validation" in line for line in rep["decision_trace"])
