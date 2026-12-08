"""Integration tests bridging real C2PA/spatial feasibility artifacts & pilot corpus into cryptolens_ref (M01-T11)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from PIL import Image

from cryptolens_ref.evidence import (
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.policy import PolicyConfig, validate_media_bounds
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.serialization import validate_report_dict

ROOT = Path(__file__).resolve().parents[1]
ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
POLICY = PolicyConfig(policy_version="1.0.0", mode="offline_strict")

C2PA_CASES = json.loads((ROOT / "experiments/c2pa-feasibility/c2pa_feasibility_results.json").read_text(encoding="utf-8"))
SPATIAL_DATA = json.loads((ROOT / "experiments/spatial-integrity/spatial_results.json").read_text(encoding="utf-8"))
PILOT_MANIFEST = json.loads((ROOT / "datasets/pilot/manifest.json").read_text(encoding="utf-8"))


def _map_c2pa_case_to_records(entry: dict) -> list[EvidenceRecord]:
    asset_id = f"sha256:{entry['sha256']}"
    cid = entry["case_id"]
    # Operational pixel-bomb case (C2PA-13)
    if cid == "C2PA-13":
        precheck = entry.get("bounded_precheck", "")
        status = VerificationStatus.FAILED if precheck.startswith("REJECT_") else VerificationStatus.VALID
        return [
            EvidenceRecord(
                evidence_id=f"{cid}-op",
                evidence_source="pillow-bounds-check",
                evidence_class=EvidenceClass.OPERATIONAL_STATE,
                claim_type="media.decompression_bounds",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=status,
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at="2026-12-08T12:00:00Z",
                algorithm_version="bounds-v1",
                calibration=None,
                failure_reason=precheck or None,
                supporting_artifact_hashes={"input": asset_id},
                policy_version="1.0.0",
                execution_environment=ENV,
                limitations=["Bounded pre-decode header admission rejected pixel bomb."],
            )
        ]

    py_res = entry["c2pa_python_result"]

    err = py_res.get("error", "")
    if not py_res.get("ok"):
        if "ManifestNotFound" in err:
            vstat = VerificationStatus.ABSENT
        else:
            vstat = VerificationStatus.FAILED
        return [
            EvidenceRecord(
                evidence_id=f"{cid}-c2pa",
                evidence_source="c2pa-python-0.39.1",
                evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
                claim_type="c2pa.manifest_parse",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=vstat,
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at="2026-12-08T12:00:00Z",
                algorithm_version="c2pa-rs-0.92.4",
                calibration=None,
                failure_reason=err or None,
                supporting_artifact_hashes={"input": asset_id},
                policy_version="1.0.0",
                execution_environment=ENV,
                limitations=["C2PA offline reader observation."],
            )
        ]

    vstate = py_res.get("validation_state")
    if vstate == "Invalid":
        return [
            EvidenceRecord(
                evidence_id=f"{cid}-c2pa",
                evidence_source="c2pa-python-0.39.1",
                evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
                claim_type="c2pa.hard_binding",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=VerificationStatus.INVALID,
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at="2026-12-08T12:00:00Z",
                algorithm_version="c2pa-rs-0.92.4",
                calibration=None,
                failure_reason="hard_binding_mismatch",
                supporting_artifact_hashes={"input": asset_id},
                policy_version="1.0.0",
                execution_environment=ENV,
                limitations=["Hard binding mismatch detected."],
            )
        ]

    if vstate == "Trusted":
        tstat = TrustStatus.TRUSTED_OFFLINE_UNCHECKED
        tv = VerificationStatus.INDETERMINATE
    else:
        tstat = TrustStatus.UNTRUSTED
        tv = VerificationStatus.INVALID

    recs = [
        EvidenceRecord(
            evidence_id=f"{cid}-c2pa",
            evidence_source="c2pa-python-0.39.1",
            evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
            claim_type="c2pa.hard_binding",
            asset_id=asset_id,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.NOT_APPLICABLE,
            observed_at="2026-12-08T12:00:00Z",
            algorithm_version="c2pa-rs-0.92.4",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={"input": asset_id},
            policy_version="1.0.0",
            execution_environment=ENV,
            limitations=["C2PA cryptographic binding verified."],
        ),
        EvidenceRecord(
            evidence_id=f"{cid}-trust",
            evidence_source="c2pa-python-0.39.1",
            evidence_class=EvidenceClass.TRUST_POLICY_OBSERVATION,
            claim_type="pki.user_anchors_offline",
            asset_id=asset_id,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=tv,
            trust_status=tstat,
            observed_at="2026-12-08T12:00:00Z",
            algorithm_version="c2pa-rs-0.92.4",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={"input": asset_id},
            policy_version="1.0.0",
            execution_environment=ENV,
            attributes={"revocation_checked": False},
            limitations=["Offline validation; live OCSP/CRL revocation skipped."],
        ),
    ]
    return recs


@pytest.mark.parametrize("entry", C2PA_CASES, ids=[c["case_id"] for c in C2PA_CASES])
def test_c2pa_feasibility_cases_reconcile_cleanly(entry: dict):
    recs = _map_c2pa_case_to_records(entry)
    rep = reconcile(recs, POLICY)
    validate_report_dict(rep)
    cid = entry["case_id"]
    if cid in ("C2PA-01", "C2PA-02", "C2PA-06"):
        assert rep["primary_summary"] == "NO_PROVENANCE"
    elif cid in ("C2PA-05", "C2PA-07"):
        assert rep["primary_summary"] == "INVALID_PROVENANCE"
    elif cid in ("C2PA-08", "C2PA-09"):
        assert rep["primary_summary"] == "UNTRUSTED_SIGNER"
    elif cid == "C2PA-13":
        assert rep["primary_summary"] == "ANALYSIS_FAILED"
    elif cid in ("C2PA-03", "C2PA-10", "C2PA-11"):
        assert rep["primary_summary"] == "VERIFIED_PROVENANCE"
        assert rep["axes"]["signer_trust"] == "TRUSTED_OFFLINE_UNCHECKED"


def test_spatial_experiment_modes_reconcile():
    # Validate recorded metrics consistency & reconcile localized vs ROOT_ONLY modes
    root_only_rows = [row for row in SPATIAL_DATA["transform_matrix"] if row["mode"] == "ROOT_ONLY"]
    assert root_only_rows and all(row["modified_tiles"] is None and row["reason"] == "ROOT_ONLY_UNLOCALIZABLE" for row in root_only_rows)

    full_edit_rows = [row for row in SPATIAL_DATA["transform_matrix"] if row["transform"] == "local_edit_16x16_full_leaves" and row["tile_size_px"] == 16]
    assert len(full_edit_rows) == 1
    tile_coords = tuple(tuple(c) for c in full_edit_rows[0]["modified_tiles"])
    asset_id = "sha256:" + "1" * 64
    r_full = EvidenceRecord(
        evidence_id="sp-full",
        evidence_source="spatial-merkle-v1",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        claim_type="spatial.merkle_tiles",
        asset_id=asset_id,
        subject_region=SubjectRegion(scope="TILE_SET", tile_coords=tile_coords, reference_mode="FULL_LEAVES"),
        verification_status=VerificationStatus.INVALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="sha256-tile-16",
        calibration=None,
        failure_reason="4 tampered tiles",
        supporting_artifact_hashes={"input": asset_id},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Localized tile verification requires stored leaf commitments."],
    )
    rep_full = reconcile([r_full], POLICY)
    validate_report_dict(rep_full)
    assert rep_full["axes"]["spatial_proof"] == "SPATIAL_VIOLATION_LOCALIZED"

    r_root = EvidenceRecord(
        evidence_id="sp-root",
        evidence_source="spatial-merkle-v1",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        claim_type="spatial.merkle_root",
        asset_id=asset_id,
        subject_region=SubjectRegion(scope="TILE_SET", reference_mode="ROOT_ONLY"),
        verification_status=VerificationStatus.INVALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-08T12:00:00Z",
        algorithm_version="sha256-root-only",
        calibration=None,
        failure_reason=root_only_rows[0]["reason"],
        supporting_artifact_hashes={"input": asset_id},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["ROOT_ONLY proof cannot localize altered regions."],
    )
    rep_root = reconcile([r_root], POLICY)
    validate_report_dict(rep_root)
    assert rep_root["axes"]["spatial_proof"] == "ROOT_ONLY_BROKEN_UNLOCALIZABLE"


def test_pilot_corpus_integrity_split_isolation_and_bounds():
    records = PILOT_MANIFEST["records"]
    assert PILOT_MANIFEST["total_assets"] == len(records) == 48
    dev_sources = {r["source_id"] for r in records if r["split"] == "pilot_dev"}
    eval_sources = {r["source_id"] for r in records if r["split"] == "pilot_eval"}
    assert dev_sources.isdisjoint(eval_sources)
    assert len(dev_sources) == 4 and len(eval_sources) == 2

    # Verify cryptographic digests and bounded admission across pilot files
    for r in records:
        fpath = ROOT / "datasets/pilot" / r["file"]
        assert fpath.exists()
        raw = fpath.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == r["sha256"]
        with Image.open(fpath) as im:
            w, h = im.size
        assert validate_media_bounds(len(raw), w, h, POLICY) is None
