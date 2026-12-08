"""Adversarial inputs, fail-closed parser/bounds validation, and sharp-edge checks (M01-T11)."""

from __future__ import annotations

import json
import math
from dataclasses import replace

import pytest
from jsonschema import ValidationError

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
from cryptolens_ref.serialization import (
    canonical_json,
    load_policy_schema,
    load_report_schema,
    validate_evidence_dict,
    validate_policy_dict,
    validate_report_dict,
)

ASSET = "sha256:" + "d" * 64
OTHER_ASSET = "sha256:" + "e" * 64
ENV_OFFLINE = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
ENV_CACHED = ExecutionEnvironment(mode="cached_trust_bundle", network_egress_allowed=False, runtime="python-3.14-ref")
ENV_ONLINE = ExecutionEnvironment(mode="online_authorized", network_egress_allowed=True, runtime="python-3.14-ref")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")


def make_rec(
    eid: str,
    cls: EvidenceClass,
    claim: str,
    vstat: VerificationStatus,
    tstat: TrustStatus = TrustStatus.NOT_APPLICABLE,
    *,
    region: SubjectRegion | None = None,
    cal: CalibrationInfo | None = None,
    attrs: dict | None = None,
    env: ExecutionEnvironment = ENV_OFFLINE,
    asset_id: str = ASSET,
    policy_version: str = "1.0.0",
    failure_reason: str | None = None,
    hashes: dict[str, str] | None = None,
    limitations: list[str] | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="adv-harness",
        evidence_class=cls,
        claim_type=claim,
        asset_id=asset_id,
        subject_region=region or SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vstat,
        trust_status=tstat,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason=failure_reason,
        supporting_artifact_hashes=hashes if hashes is not None else {"input": asset_id},
        policy_version=policy_version,
        execution_environment=env,
        attributes=attrs or {},
        limitations=limitations if limitations is not None else ["Adversarial harness record."],
    )


# --- ADV-01..08: Fail-closed evidence & policy validation ---


@pytest.mark.parametrize("bad_eid", ["", "x" * 129])
def test_adv_invalid_evidence_id_length(bad_eid: str):
    with pytest.raises(ValueError, match="evidence_id"):
        make_rec(bad_eid, EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.sig", VerificationStatus.ABSENT)


@pytest.mark.parametrize("field_name,bad_val", [("evidence_source", ""), ("evidence_source", "s" * 129), ("claim_type", ""), ("claim_type", "c" * 129)])
def test_adv_invalid_metadata_field_lengths(field_name: str, bad_val: str):
    kwargs = {
        "evidence_id": "e-1",
        "evidence_source": "src",
        "evidence_class": EvidenceClass.CRYPTOGRAPHIC_FACT,
        "claim_type": "c2pa.sig",
        "asset_id": ASSET,
        "subject_region": SubjectRegion(scope="WHOLE_ASSET"),
        "verification_status": VerificationStatus.ABSENT,
        "trust_status": TrustStatus.NOT_APPLICABLE,
        "observed_at": "2026-12-08T12:00:00Z",
        "algorithm_version": "1.0",
        "calibration": None,
        "failure_reason": None,
        "supporting_artifact_hashes": {},
        "policy_version": "1.0.0",
        "execution_environment": ENV_OFFLINE,
        "limitations": ["ok"],
    }
    kwargs[field_name] = bad_val
    with pytest.raises(ValueError):
        EvidenceRecord(**kwargs)


@pytest.mark.parametrize("bad_ts", ["", None])
def test_adv_missing_required_timestamp_or_version(bad_ts):
    with pytest.raises(ValueError):
        EvidenceRecord(
            evidence_id="e-ts",
            evidence_source="src",
            evidence_class=EvidenceClass.OPERATIONAL_STATE,
            claim_type="op",
            asset_id=ASSET,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at=bad_ts or "",
            algorithm_version="",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={},
            policy_version="",
            execution_environment=ENV_OFFLINE,
            limitations=["lim"],
        )


def test_adv_rejects_bad_supporting_artifact_hashes_and_blank_limitations():
    with pytest.raises(ValueError, match="supporting_artifact_hashes"):
        make_rec("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa", VerificationStatus.ABSENT, hashes={"bad": "sha256:xyz"})
    with pytest.raises(ValueError, match="limitations"):
        make_rec("e1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa", VerificationStatus.ABSENT, limitations=["   "])


def test_adv_rejects_boolean_or_string_unit_float_and_probabilistic_misuse():
    with pytest.raises(ValueError, match="numeric"):
        CalibrationInfo(is_probabilistic=True, calibrated=True, score=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Non-probabilistic"):
        CalibrationInfo(is_probabilistic=False, calibrated=False, score=0.1)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"policy_version": "  "},
        {"mode": "cloud_upload"},
        {"forbid_scalar_averaging": False},
        {"passive_suspicion_threshold": float("nan")},
        {"passive_suspicion_threshold": 1.2},
        {"watermark_max_fpr": 0.0},
        {"watermark_max_fpr": 0.1},
        {"min_image_dimension_px": 8},
        {"max_file_bytes": 100},
        {"max_total_pixels": 64},
    ],
)
def test_adv_policy_config_rejects_unsafe_defaults(kwargs: dict):
    with pytest.raises(ValueError):
        PolicyConfig(**kwargs)


def test_adv_policy_serializes_to_valid_schema():
    d = POLICY.to_dict()
    validate_policy_dict(d)
    assert load_policy_schema()["$id"].endswith("policy.v1.schema.json")
    assert load_report_schema()["$id"].endswith("verification-report.v1.schema.json")


# --- ADV-09..14: Resource bounds, decompression bombs, and spatial proofs ---


@pytest.mark.parametrize(
    "file_bytes,width,height,expected",
    [
        (0, 512, 512, "FAILED_FILE_SIZE_BOUNDS"),
        (-10, 512, 512, "FAILED_FILE_SIZE_BOUNDS"),
        (64 * 1024 * 1024 + 1, 512, 512, "FAILED_FILE_SIZE_BOUNDS"),
        (1024, 0, 512, "FAILED_INVALID_DIMENSIONS"),
        (1024, 512, -1, "FAILED_INVALID_DIMENSIONS"),
        (2048, 100_000, 100_000, "FAILED_DECOMPRESSION_PIXEL_BOMB"),
        (2048, 32, 128, "DEGRADED_BELOW_MIN_DIMENSION"),
        (2048, 512, 512, None),
    ],
)
def test_adv_validate_media_bounds(file_bytes: int, width: int, height: int, expected: str | None):
    assert validate_media_bounds(file_bytes, width, height, POLICY) == expected


@pytest.mark.parametrize("bad_arg", [(True, 100, 100), (1024, False, 100), (1024, 100, "100")])
def test_adv_validate_media_bounds_rejects_booleans_and_non_ints(bad_arg):
    with pytest.raises(TypeError):
        validate_media_bounds(*bad_arg, POLICY)  # type: ignore[arg-type]


def test_adv_root_only_cannot_smuggle_tile_coords():
    with pytest.raises(ValueError, match="ROOT_ONLY"):
        make_rec(
            "sp-bad",
            EvidenceClass.SPATIAL_INTEGRITY_PROOF,
            "spatial.merkle",
            VerificationStatus.INVALID,
            region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 1),), reference_mode="ROOT_ONLY"),
        )


def test_adv_subject_region_validation():
    with pytest.raises(ValueError, match="scope"):
        SubjectRegion(scope="ARBITRARY_BLOB")
    with pytest.raises(ValueError, match="reference_mode"):
        SubjectRegion(scope="TILE_SET", reference_mode="PERCEPTUAL")
    with pytest.raises(ValueError, match="tile coordinate"):
        SubjectRegion(scope="TILE_SET", tile_coords=((-1, 0),))
    reg = SubjectRegion(scope="TILE_SET", tile_coords=((1, 2),), reference_mode="SUBSET_PROOFS", detail="header")
    assert reg.to_dict()["tile_coords"] == [[1, 2]]


def test_adv_execution_environment_rejects_egress_in_offline_strict_and_bad_mode():
    with pytest.raises(ValueError, match="offline_strict"):
        ExecutionEnvironment(mode="offline_strict", network_egress_allowed=True, runtime="ref")
    with pytest.raises(ValueError, match="Invalid execution mode"):
        ExecutionEnvironment(mode="untrusted_cloud", network_egress_allowed=False, runtime="ref")
    with pytest.raises(ValueError, match="runtime"):
        ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="   ")


def test_adv_offline_strict_reconcile_rejects_online_authorized_record():
    r = make_rec("e-online", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.sig", VerificationStatus.VALID, env=ENV_ONLINE)
    with pytest.raises(ValueError, match="network egress"):
        reconcile([r], POLICY)


# --- ADV-15..28: Cryptographic/trust/conflict/malformed/abstention edge cases ---


def test_adv_empty_records_and_policy_version_mismatch_fail_closed():
    with pytest.raises(ValueError, match="At least one"):
        reconcile([], POLICY)
    r = make_rec("e-pv", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.sig", VerificationStatus.ABSENT, policy_version="2.0.0")
    with pytest.raises(ValueError, match="Policy version mismatch"):
        reconcile([r], POLICY)


@pytest.mark.parametrize(
    "crypto_status,expected_axis,expected_integrity,expected_summary",
    [
        (VerificationStatus.FAILED, "MALFORMED_MANIFEST", "NO_HARD_BINDING", "INVALID_PROVENANCE"),
        (VerificationStatus.UNSUPPORTED, "UNSUPPORTED", "NO_HARD_BINDING", "UNSUPPORTED_ASSET"),
        (VerificationStatus.UNAVAILABLE, "UNAVAILABLE", "NO_HARD_BINDING", "ABSTAIN"),
        (VerificationStatus.INDETERMINATE, "UNAVAILABLE", "NO_HARD_BINDING", "ABSTAIN"),
    ],
)
def test_adv_crypto_error_and_unsupported_states_never_pass(
    crypto_status: VerificationStatus,
    expected_axis: str,
    expected_integrity: str,
    expected_summary: str,
):
    rep = reconcile([make_rec("e-c", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.manifest", crypto_status)], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["provenance_status"] == expected_axis
    assert rep["axes"]["content_integrity"] == expected_integrity
    assert rep["primary_summary"] == expected_summary
    assert "VERIFIED_PROVENANCE" not in rep["summary_labels"]


@pytest.mark.parametrize(
    "trust_status,vstat,attrs,expected_trust,expected_summary",
    [
        (TrustStatus.REVOKED, VerificationStatus.INVALID, {}, "REVOKED_SIGNER", "INVALID_PROVENANCE"),
        (TrustStatus.EXPIRED, VerificationStatus.INVALID, {}, "EXPIRED_WITHOUT_TSA", "UNTRUSTED_SIGNER"),
        (TrustStatus.UNKNOWN, VerificationStatus.INDETERMINATE, {}, "UNTRUSTED_SIGNER", "UNTRUSTED_SIGNER"),
        (TrustStatus.SELF_ASSERTED, VerificationStatus.VALID, {}, "UNTRUSTED_SIGNER", "UNTRUSTED_SIGNER"),
        (TrustStatus.TRUSTED_VERIFIED, VerificationStatus.VALID, {"revocation_checked": False}, "TRUSTED_OFFLINE_UNCHECKED", "VERIFIED_PROVENANCE"),
        (TrustStatus.TRUSTED_VERIFIED, VerificationStatus.VALID, {"revocation_checked": True}, "TRUSTED_REVOCATION_CHECKED", "VERIFIED_PROVENANCE"),
    ],
)
def test_adv_signer_trust_states_and_offline_revocation_guard(
    trust_status: TrustStatus,
    vstat: VerificationStatus,
    attrs: dict,
    expected_trust: str,
    expected_summary: str,
):
    rep = reconcile([
        make_rec("e-c", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        make_rec("e-t", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", vstat, trust_status, attrs=attrs),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["signer_trust"] == expected_trust
    assert rep["primary_summary"] == expected_summary


def test_adv_valid_crypto_without_trust_observation_fails_to_untrusted():
    rep = reconcile([
        make_rec("e-c", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["signer_trust"] == "UNTRUSTED_SIGNER"
    assert rep["primary_summary"] == "UNTRUSTED_SIGNER"


def test_adv_cf03_crypto_intact_vs_passive_anomaly_and_cf04_spatial_vs_clean_passive():
    rep = reconcile([
        make_rec("e-c", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        make_rec("e-t", EvidenceClass.TRUST_POLICY_OBSERVATION, "pki.x509", VerificationStatus.VALID, TrustStatus.TRUSTED_VERIFIED, attrs={"revocation_checked": True}),
        make_rec("e-p", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.trufor", VerificationStatus.VALID,
                 cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.91, threshold_applied=0.5)),
        make_rec("e-sp", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.INVALID,
                 region=SubjectRegion(scope="TILE_SET", tile_coords=((0, 2),), reference_mode="SUBSET_PROOFS")),
        make_rec("e-p2", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.other", VerificationStatus.VALID,
                 cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.05, threshold_applied=0.5)),
    ], POLICY)
    validate_report_dict(rep)
    codes = {c["conflict_code"] for c in rep["conflicts"]}
    assert "CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY" in codes
    assert "CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE" in codes
    assert "CF-06_CONFLICTING_PASSIVE_DETECTORS" in codes
    assert rep["primary_summary"] == "SPATIAL_INTEGRITY_VIOLATION"


def test_adv_cf06_conflicting_whole_asset_spatial_triggers_abstention_when_no_provenance():
    rep = reconcile([
        make_rec("e-sp1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.v1", VerificationStatus.VALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
        make_rec("e-sp2", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.v2", VerificationStatus.INVALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES")),
    ], POLICY)
    validate_report_dict(rep)
    assert any(c["conflict_code"] == "CF-06_CONFLICTING_SAME_CLASS_RECORDS" for c in rep["conflicts"])
    assert rep["abstention"]["abstained"] is True
    assert "ABSTAIN" in rep["summary_labels"]


def test_adv_watermark_high_fpr_rejected_and_provenance_watermark_low_fpr_accepted():
    rep_high_fpr = reconcile([
        make_rec("e-w1", EvidenceClass.WATERMARK_OUTPUT, "wm.trustmark", VerificationStatus.VALID,
                 cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.95, empirical_fpr=0.04),
                 attrs={"watermark_kind": "ai_generated"}),
    ], POLICY)
    assert rep_high_fpr["axes"]["watermark_evidence"] == "NO_WATERMARK_DETECTED"

    rep_low_fpr = reconcile([
        make_rec("e-w2", EvidenceClass.WATERMARK_OUTPUT, "wm.trustmark", VerificationStatus.VALID,
                 cal=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.95, empirical_fpr=1e-4),
                 attrs={"watermark_kind": "provenance_id"}),
    ], POLICY)
    assert rep_low_fpr["axes"]["watermark_evidence"] == "PROVENANCE_WATERMARK_DETECTED"


def test_adv_operational_states_and_passive_indeterminate_abstention():
    rep = reconcile([
        make_rec("e-op-fail", EvidenceClass.OPERATIONAL_STATE, "decode.png", VerificationStatus.FAILED, failure_reason="IHDR pixel bomb"),
        make_rec("e-op-unsup", EvidenceClass.OPERATIONAL_STATE, "codec.heic", VerificationStatus.UNSUPPORTED),
        make_rec("e-passive", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.trufor", VerificationStatus.INDETERMINATE),
        make_rec("e-sp-full", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.VALID, region=SubjectRegion(scope="TILE_SET", reference_mode="FULL_LEAVES")),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["primary_summary"] == "ANALYSIS_FAILED"
    assert "UNSUPPORTED_ASSET" in rep["summary_labels"]
    assert rep["axes"]["forensic_suspicion"] == "DEGRADED_OR_OOD_ABSTAINED"
    assert rep["axes"]["spatial_proof"] == "ALL_TILES_INTACT"
    assert rep["abstention"]["abstained"] is True


def test_adv_passive_all_unavailable_or_unsupported_resolves_not_run():
    rep = reconcile([
        make_rec("e-p-u", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.trufor", VerificationStatus.UNAVAILABLE),
        make_rec("e-wm-u", EvidenceClass.WATERMARK_OUTPUT, "wm.trustmark", VerificationStatus.UNSUPPORTED),
        make_rec("e-sp-root", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.VALID, region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="ROOT_ONLY")),
    ], POLICY)
    validate_report_dict(rep)
    assert rep["axes"]["forensic_suspicion"] == "NOT_RUN"
    assert rep["axes"]["watermark_evidence"] == "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
    assert rep["axes"]["spatial_proof"] == "ROOT_ONLY_INTACT"


def test_adv_malformed_json_and_schema_rejection():
    with pytest.raises(json.JSONDecodeError):
        json.loads('{"schema_version": "cryptolens.evidence.v1", "broken": ')
    bad_ev = make_rec("e-1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa", VerificationStatus.ABSENT).to_dict()
    bad_ev["unknown_extra_field"] = "injected"
    with pytest.raises(ValidationError):
        validate_evidence_dict(bad_ev)
    assert '"a":1' in canonical_json({"b": 2, "a": 1})
