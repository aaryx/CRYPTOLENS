import math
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
from cryptolens_ref.serialization import load_evidence_schema, validate_evidence_dict, canonical_json

ASSET = "sha256:" + "a" * 64


def make_env(mode="offline_strict"):
    return ExecutionEnvironment(mode=mode, network_egress_allowed=False, runtime="python-3.14-ref")


def test_evidence_record_validates_against_schema():
    rec = EvidenceRecord(
        evidence_id="ev-c2pa-1",
        evidence_source="c2patool-0.29.0",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.hard_binding",
        asset_id=ASSET,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T10:00:00Z",
        algorithm_version="sha256+es256",
        calibration=CalibrationInfo(is_probabilistic=False, calibrated=False),
        failure_reason=None,
        supporting_artifact_hashes={"input": ASSET},
        policy_version="1.0.0",
        execution_environment=make_env(),
        limitations=["Signature verifies bytes against embedded key only; does not establish scene truth."],
    )
    d = rec.to_dict()
    validate_evidence_dict(d)
    assert d["schema_version"] == "cryptolens.evidence.v1"


@pytest.mark.parametrize("bad_score", [float("nan"), float("inf"), float("-inf"), -0.01, 1.01])
def test_rejects_non_finite_or_out_of_range_scores(bad_score):
    with pytest.raises(ValueError):
        CalibrationInfo(is_probabilistic=True, calibrated=True, score=bad_score)


def test_rejects_probabilistic_flag_mismatch_on_crypto_fact():
    with pytest.raises(ValueError):
        EvidenceRecord(
            evidence_id="ev-bad",
            evidence_source="c2pa",
            evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
            claim_type="c2pa.sig",
            asset_id=ASSET,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at="2026-12-08T10:00:00Z",
            algorithm_version="es256",
            calibration=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.95),
            failure_reason=None,
            supporting_artifact_hashes={},
            policy_version="1.0.0",
            execution_environment=make_env(),
            limitations=["test"],
        )


def test_rejects_empty_limitations_and_bad_asset_id():
    with pytest.raises(ValueError):
        EvidenceRecord(
            evidence_id="ev-bad-asset",
            evidence_source="test",
            evidence_class=EvidenceClass.OPERATIONAL_STATE,
            claim_type="ingest",
            asset_id="md5:1234",
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.FAILED,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at="2026-12-08T10:00:00Z",
            algorithm_version="v1",
            calibration=None,
            failure_reason="bad",
            supporting_artifact_hashes={},
            policy_version="1.0.0",
            execution_environment=make_env(),
            limitations=[],
        )


def test_canonical_json_is_deterministic_and_rejects_nan():
    a = {"b": 1, "a": [2, 3]}
    b = {"a": [2, 3], "b": 1}
    assert canonical_json(a) == canonical_json(b)
    with pytest.raises(ValueError):
        canonical_json({"x": math.nan})
    assert load_evidence_schema()["title"] == "CRYPTOLENS Evidence Record v1"
