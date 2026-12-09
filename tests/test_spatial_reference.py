"""Unit tests for Python spatial reference library & M03-T10 reconciliation rules."""

from __future__ import annotations

import io
from PIL import Image
import pytest

from cryptolens_ref.evidence import (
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
from cryptolens_ref.spatial import (
    CanonicalBounds,
    build_commitment,
    canonicalize_image_bytes,
    generate_selective_proofs,
    verify_spatial_proof,
)


def _png_bytes(w: int, h: int, color=(40, 120, 200, 255)) -> bytes:
    im = Image.new("RGBA", (w, h), color)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def test_python_spatial_full_selective_and_root_only():
    raw = _png_bytes(65, 37)
    canon = canonicalize_image_bytes(raw, "png", CanonicalBounds())
    ref_id = "sha256:" + "1" * 64
    comm, leaves = build_commitment(canon, ref_id, 16, 16)
    assert comm["cols"] == 5 and comm["rows"] == 3 and comm["tree_size"] == 15

    # Modify 1 byte in pixel array (top-left tile 0,0)
    from dataclasses import replace
    mod_px = bytearray(canon.pixels)
    mod_px[0] ^= 0xFF
    cand = replace(canon, pixels=bytes(mod_px))

    root_res = verify_spatial_proof(cand, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "ROOT_ONLY",
    })
    assert root_res["root_only_broken_unlocalizable"] is True
    assert root_res["mismatched_coords"] == []

    full_res = verify_spatial_proof(cand, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    })
    assert full_res["mismatched_coords"] == [[0, 0]]

    sel_bundle = generate_selective_proofs(canon, ref_id, 16, 16, [(0, 0), (2, 4)])
    sel_bundle["selective_proofs"][1]["audit_path"][0]["sibling_hash"] = "sha256:" + "0" * 64
    sel_res = verify_spatial_proof(cand, sel_bundle)
    assert sel_res["tile_states"]["0,0"] == "VERIFIED_REFERENCE_MISMATCH"
    assert sel_res["tile_states"]["2,4"] == "INVALID_PROOF"
    assert sel_res["tile_states"]["1,1"] == "UNKNOWN_REGION"
    assert sel_res["invalid_proof_count"] == 1
    assert sel_res["unknown_tile_count"] == 13


def test_untrusted_spatial_ref_and_partial_coverage_surfaced_in_reconcile():
    asset = "sha256:" + "a" * 64
    env = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")
    pol = PolicyConfig(policy_version="1.0.0", mode="offline_strict")

    sp = EvidenceRecord(
        evidence_id="sp-untr",
        evidence_source="cryptolens-spatial",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        claim_type="spatial.merkle_proof",
        asset_id=asset,
        subject_region=SubjectRegion(scope="TILE_SET", reference_mode="SUBSET_PROOFS"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.UNTRUSTED,
        observed_at="2026-12-09T12:00:00Z",
        algorithm_version="cryptolens.spatial.merkle.v1",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={"input": asset},
        policy_version="1.0.0",
        execution_environment=env,
        attributes={"spatial_coverage": 0.25},
        limitations=["Subset verified."],
    )
    rep = reconcile([sp], pol)
    validate_report_dict(rep)
    assert "UNTRUSTED_SIGNER" in rep["summary_labels"]
    assert any("INV-SP-06" in lim for lim in rep["limitations"])
    assert any("INV-SP-03" in lim for lim in rep["limitations"])
