"""Property-based invariant tests (Hypothesis) & branch coverage suite (M01-T11)."""

from __future__ import annotations

from dataclasses import replace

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
from cryptolens_ref.policy import PolicyConfig, validate_media_bounds
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.serialization import canonical_json, validate_report_dict

ASSET = "sha256:" + "f" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")

FORBIDDEN_SCALAR_KEYS = frozenset({
    "authenticity_percentage",
    "authenticity_score",
    "overall_score",
    "ai_probability",
})


def build_valid_record_from_spec(idx: int, spec: tuple) -> EvidenceRecord:
    cls, vstat, tstat, wm_kind, score = spec
    cal = None
    region = SubjectRegion(scope="WHOLE_ASSET")
    attrs = {}
    if cls == EvidenceClass.SPATIAL_INTEGRITY_PROOF:
        ref = "ROOT_ONLY" if idx % 2 == 0 else "FULL_LEAVES"
        region = SubjectRegion(scope="TILE_SET" if ref == "FULL_LEAVES" else "WHOLE_ASSET", reference_mode=ref)
    if cls == EvidenceClass.SIGNER_ASSERTION:
        attrs = {"digital_source_type": "digitalCapture" if idx % 2 == 0 else "trainedAlgorithmicMedia"}
    if cls == EvidenceClass.WATERMARK_OUTPUT:
        cal = CalibrationInfo(is_probabilistic=True, calibrated=True, score=score, empirical_fpr=1e-4)
        attrs = {"watermark_kind": wm_kind}
    if cls == EvidenceClass.PASSIVE_FORENSIC_PREDICTION:
        cal = CalibrationInfo(is_probabilistic=True, calibrated=True, score=score, threshold_applied=0.5)
    if cls == EvidenceClass.TRUST_POLICY_OBSERVATION:
        attrs = {"revocation_checked": False}
    return EvidenceRecord(
        evidence_id=f"ev-{idx:02d}",
        evidence_source="pbt-gen",
        evidence_class=cls,
        claim_type=f"claim.{cls.value.lower()}",
        asset_id=ASSET,
        subject_region=region,
        verification_status=vstat,
        trust_status=tstat if cls == EvidenceClass.TRUST_POLICY_OBSERVATION else TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason="generated-failure" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=attrs,
        limitations=["PBT generated limitation."],
    )


record_spec_st = st.tuples(
    st.sampled_from(list(EvidenceClass)),
    st.sampled_from(list(VerificationStatus)),
    st.sampled_from(list(TrustStatus)),
    st.sampled_from(["ai_generated", "provenance_id"]),
    st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)


@settings(max_examples=120, deadline=None)
@given(st.lists(record_spec_st, min_size=1, max_size=7))
def test_pbt_reconciliation_global_invariants(specs: list[tuple]):
    records = [build_valid_record_from_spec(i, sp) for i, sp in enumerate(specs)]
    report = reconcile(records, POLICY)
    validate_report_dict(report)

    # INV-01: Never emit scalar authenticity score
    assert FORBIDDEN_SCALAR_KEYS.isdisjoint(report.keys())

    # INV-02: Missing provenance alone never claims manipulation or invalid provenance
    crypto = [r for r in records if r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT]
    passive = [r for r in records if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION]
    spatial = [r for r in records if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF]
    ops = [r for r in records if r.evidence_class == EvidenceClass.OPERATIONAL_STATE]
    if crypto and all(r.verification_status == VerificationStatus.ABSENT for r in crypto):
        assert report["axes"]["provenance_status"] == "NO_PROVENANCE"
        assert "NO_PROVENANCE" in report["summary_labels"]
        assert "INVALID_PROVENANCE" not in report["summary_labels"] or any(
            r.evidence_class == EvidenceClass.OPERATIONAL_STATE and r.verification_status == VerificationStatus.FAILED for r in ops
        )

    # INV-03: Crypto or spatial INVALID never yields VERIFIED_PROVENANCE or NO_PROVENANCE as primary
    if any(r.verification_status == VerificationStatus.INVALID for r in crypto) or any(
        r.verification_status == VerificationStatus.INVALID for r in spatial
    ):
        assert report["primary_summary"] not in ("VERIFIED_PROVENANCE", "NO_PROVENANCE")

    # INV-09: Passive predictions alone never set HARD_BINDING_BROKEN or INVALID_BINDING
    if not any(r.verification_status == VerificationStatus.INVALID for r in crypto):
        assert report["axes"]["content_integrity"] != "HARD_BINDING_BROKEN"
        assert report["axes"]["provenance_status"] != "INVALID_BINDING"

    # INV-11: Operational FAILED or UNSUPPORTED never yields clean pass
    if any(r.verification_status in (VerificationStatus.FAILED, VerificationStatus.UNSUPPORTED) for r in ops):
        assert report["primary_summary"] in ("ANALYSIS_FAILED", "UNSUPPORTED_ASSET")

    # INV-07: Conflicts preserved whenever present
    if report["conflicts"]:
        assert "CONFLICTING_EVIDENCE" in report["summary_labels"]

    # Canonical JSON roundtrip is strictly deterministic
    assert canonical_json(report) == canonical_json(report)


@settings(max_examples=80, deadline=None)
@given(st.lists(record_spec_st, min_size=2, max_size=6), st.data())
def test_pbt_permutation_invariance_arbitrary_sets(specs: list[tuple], data: st.DataObject):
    records = [build_valid_record_from_spec(i, sp) for i, sp in enumerate(specs)]
    permuted = data.draw(st.permutations(records))
    r1 = reconcile(records, POLICY)
    r2 = reconcile(permuted, POLICY)
    assert r1 == r2


@settings(max_examples=80, deadline=None)
@given(
    st.integers(min_value=-10, max_value=100_000_000),
    st.integers(min_value=-10, max_value=100_000),
    st.integers(min_value=-10, max_value=100_000),
)
def test_pbt_media_bounds_never_crashes(file_bytes: int, width: int, height: int):
    res = validate_media_bounds(file_bytes, width, height, POLICY)
    assert res in (
        None,
        "FAILED_FILE_SIZE_BOUNDS",
        "FAILED_INVALID_DIMENSIONS",
        "FAILED_DECOMPRESSION_PIXEL_BOMB",
        "DEGRADED_BELOW_MIN_DIMENSION",
    )


def test_pbt_supplementary_branches_passive_invalid_and_empty_labels():
    # Cover PASSIVE_FORENSIC_PREDICTION with verification_status == INVALID (even without score)
    r_p_inv = EvidenceRecord(
        evidence_id="p-inv",
        evidence_source="passive.anom",
        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        claim_type="passive.tamper",
        asset_id=ASSET,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.INVALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=None,
        failure_reason="flagged",
        supporting_artifact_hashes={},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Passive signal only."],
    )
    rep = reconcile([r_p_inv], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["forensic_suspicion"] == "ELEVATED_ANOMALY_CALIBRATED"
    assert "MANIPULATION_SUSPECTED" in rep["summary_labels"]

    # Cover cached_trust_bundle mode allowing trustworthy fallback branch
    cached_policy = PolicyConfig(policy_version="1.0.0", mode="cached_trust_bundle", require_revocation_check_for_full_trust=False)
    r_c = EvidenceRecord(
        evidence_id="c-1",
        evidence_source="c2pa",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.hard_binding",
        asset_id=ASSET,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={},
        policy_version="1.0.0",
        execution_environment=ExecutionEnvironment(mode="cached_trust_bundle", network_egress_allowed=False, runtime="ref"),
        limitations=["Cached trust store."],
    )
    r_t = replace(
        r_c,
        evidence_id="t-1",
        evidence_class=EvidenceClass.TRUST_POLICY_OBSERVATION,
        claim_type="pki.x509",
        trust_status=TrustStatus.TRUSTED_VERIFIED,
    )
    rep_cached = reconcile([r_c, r_t], cached_policy)
    validate_report_dict(rep_cached)
    assert rep_cached["axes"]["signer_trust"] == "TRUSTED_REVOCATION_CHECKED"

    # Spatial unavailable/failed branch & passive NOT_RUN fallback when op state only valid
    r_sp_u = replace(r_p_inv, evidence_id="sp-u", evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF, verification_status=VerificationStatus.ABSENT)
    rep_sp_u = reconcile([r_sp_u], POLICY)
    assert rep_sp_u["axes"]["spatial_proof"] == "PROOF_MISSING_OR_MALFORMED"

    # Regression for Hypothesis counterexample: INVALID spatial must never be masked by UNAVAILABLE spatial
    r_sp_inv = replace(
        r_p_inv,
        evidence_id="sp-inv-1",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        verification_status=VerificationStatus.INVALID,
        subject_region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 0),), reference_mode="FULL_LEAVES"),
    )
    r_sp_unavail = replace(
        r_p_inv,
        evidence_id="sp-unavail-2",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        verification_status=VerificationStatus.UNAVAILABLE,
        subject_region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="ROOT_ONLY"),
    )
    rep_sp_regress = reconcile([r_sp_inv, r_sp_unavail], POLICY)
    validate_report_dict(rep_sp_regress)
    assert rep_sp_regress["axes"]["spatial_proof"] == "SPATIAL_VIOLATION_LOCALIZED"
    assert rep_sp_regress["primary_summary"] == "SPATIAL_INTEGRITY_VIOLATION"

    # Cover fallback labels == [] -> INSUFFICIENT_EVIDENCE (provenance UNAVAILABLE + low passive anomaly)
    r_c_unavail = replace(r_c, evidence_id="c-unavail", verification_status=VerificationStatus.UNAVAILABLE)
    r_p_clean = replace(
        r_p_inv,
        evidence_id="p-clean",
        verification_status=VerificationStatus.VALID,
        failure_reason=None,
        calibration=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.05, threshold_applied=0.5),
    )
    rep_insuff = reconcile([r_c_unavail, r_p_clean], POLICY)
    validate_report_dict(rep_insuff)
    assert rep_insuff["primary_summary"] == "INSUFFICIENT_EVIDENCE"
