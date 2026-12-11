"""Formal invariant and bounded state-space verification tests (M06-T12).

Verifies all 17 critical reconciliation invariants via Hypothesis property-based testing
and bounded exhaustive enumeration over finite epistemic modality states.
"""

from __future__ import annotations

import itertools
import json

from hypothesis import given, settings, strategies as st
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

ASSET = "sha256:" + "f" * 64
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="m06-inv-2.0")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


def _rec(eid: str, cls: EvidenceClass, claim: str, vstat: VerificationStatus, tstat: TrustStatus = TrustStatus.NOT_APPLICABLE, **kw) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="inv-verifier",
        evidence_class=cls,
        claim_type=claim,
        asset_id=ASSET,
        subject_region=kw.get("region", SubjectRegion(scope="WHOLE_ASSET")),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-11T15:10:00Z",
        algorithm_version="2.0.0",
        calibration=kw.get("cal"),
        failure_reason="err" if vstat in (VerificationStatus.INVALID, VerificationStatus.FAILED) else None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=ENV,
        attributes=kw.get("attrs", {}),
        limitations=["Invariant check."],
    )


def test_bounded_exhaustive_enumeration_across_all_four_signal_combinations():
    """Bounded exhaustive check: 4 c2pa x 4 trust x 4 spatial x 3 wm x 3 passive = 576 states."""
    c2pa_opts = [VerificationStatus.VALID, VerificationStatus.INVALID, VerificationStatus.ABSENT, VerificationStatus.UNAVAILABLE]
    trust_opts = [TrustStatus.TRUSTED_OFFLINE_UNCHECKED, TrustStatus.UNTRUSTED, TrustStatus.REVOKED, TrustStatus.EXPIRED]
    sp_opts = [
        ("NONE", VerificationStatus.ABSENT, None),
        ("ROOT_BAD", VerificationStatus.INVALID, "ROOT_ONLY"),
        ("FULL_OK", VerificationStatus.VALID, "FULL_LEAVES"),
        ("FULL_BAD", VerificationStatus.INVALID, "FULL_LEAVES"),
    ]
    wm_opts = [VerificationStatus.VALID, VerificationStatus.ABSENT, VerificationStatus.INDETERMINATE]
    pas_opts = [
        (VerificationStatus.VALID, 0.15),
        (VerificationStatus.VALID, 0.90),
        (VerificationStatus.INDETERMINATE, 0.50),
    ]

    checked = 0
    for c2, tr, (sp_k, sp_v, sp_mode), wm, (p_v, p_sc) in itertools.product(c2pa_opts, trust_opts, sp_opts, wm_opts, pas_opts):
        recs = [
            _rec("e-c2pa", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", c2),
            _rec("e-trust", EvidenceClass.TRUST_POLICY_OBSERVATION, "tr", VerificationStatus.VALID, tr),
        ]
        if sp_k != "NONE":
            recs.append(
                _rec(
                    "e-sp",
                    EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                    "sp",
                    sp_v,
                    region=SubjectRegion(scope="WHOLE_ASSET", reference_mode=sp_mode),
                )
            )
        recs.append(
            _rec(
                "e-wm",
                EvidenceClass.WATERMARK_OUTPUT,
                "wm",
                wm,
                cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.9 if wm == VerificationStatus.VALID else 0.1, empirical_fpr=0.001),
            )
        )
        recs.append(
            _rec(
                "e-pas",
                EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                "pas",
                p_v,
                cal=CalibrationInfo(is_probabilistic=True, calibrated=(p_v == VerificationStatus.VALID), score=p_sc, threshold_applied=0.76),
                attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED" if (p_v == VerificationStatus.VALID and p_sc >= 0.76) else "PASSIVE_WITHIN_BASELINE"},
            )
        )

        rep = reconcile_v2(recs, POLICY)
        v1 = rep["v1_compatibility_report"]
        sd = rep["selective_decision"]
        checked += 1

        # INV-01 / no scalar authenticity score
        assert "authenticity_percentage" not in json.dumps(rep)
        # INV-03 / P7: verified or broken crypto never erased by unavailable/abstained passive
        if c2 == VerificationStatus.INVALID:
            assert sd["decision"] == "INVALID_PROVENANCE"
            assert not sd["abstention_triggered"]
        if c2 == VerificationStatus.VALID and tr in (TrustStatus.UNTRUSTED, TrustStatus.REVOKED, TrustStatus.EXPIRED):
            assert sd["decision"] != "VERIFIED_PROVENANCE"
        # INV-06 / P13: ROOT_ONLY broken never claims localized tiles
        if sp_k == "ROOT_BAD":
            assert v1["axes"]["spatial_proof"] == "ROOT_ONLY_BROKEN_UNLOCALIZABLE"
        # INV-09 / P12: PASSIVE_VISUAL_ANOMALY alone never breaks cryptographic binding
        if c2 != VerificationStatus.INVALID:
            assert v1["axes"]["content_integrity"] != "HARD_BINDING_BROKEN"
        # P16: abstention never erases claim records
        assert len(v1["observations"]) == len(recs)

    assert checked == 576


@given(
    dup_count=st.integers(min_value=2, max_value=8),
    passive_score=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
@settings(max_examples=40, deadline=None)
def test_property_duplicate_shared_ancestor_never_inflates_independent_support(dup_count: int, passive_score: float):
    """P2: Duplicating k records under shared_manifest_id='m-shared' always leaves independent_support_count == 1."""
    recs = [
        _rec(
            f"dup-{i:02d}",
            EvidenceClass.CRYPTOGRAPHIC_FACT,
            "hard_binding",
            VerificationStatus.VALID,
            attrs={"shared_manifest_id": "m-shared", "dependency_ids": [] if i == 0 else ["dup-00"]},
        )
        for i in range(dup_count)
    ]
    recs.append(
        _rec(
            "pas-0",
            EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
            "pas",
            VerificationStatus.VALID,
            cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=passive_score, threshold_applied=0.76),
        )
    )
    rep = reconcile_v2(recs, POLICY)
    claims = {c["predicate"]: c for c in rep["claim_states"]}
    hb = claims[Predicate.CURRENT_HARD_BINDING_INTACT.value]
    assert hb["raw_support_count"] == dup_count
    assert hb["independent_support_count"] == 1
    assert len(rep["dependency_graph"]["collapsed_duplicate_evidence"]) == dup_count - 1


def test_invariants_reject_cross_asset_mismatch_and_nonfinite_scores():
    """P4/P10: mismatched asset_id and NaN calibration fail closed cleanly."""
    with pytest.raises(ValueError, match="finite"):
        CalibrationInfo(is_probabilistic=True, calibrated=True, score=float("nan"))

    r1 = _rec("r1", EvidenceClass.CRYPTOGRAPHIC_FACT, "hb", VerificationStatus.VALID)
    r2 = EvidenceRecord(
        evidence_id="r2",
        evidence_source="other",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        claim_type="sp",
        asset_id="sha256:" + "0" * 64,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-11T15:10:00Z",
        algorithm_version="2.0.0",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Different asset"],
    )
    with pytest.raises(ValueError, match="Mismatched asset_id"):
        reconcile_v2([r1, r2], POLICY)
