"""Mission 05 (M05-T01) Remediation & Registry Cryptographic Binding Verification Tests."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path

import numpy as np
from PIL import Image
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
from cryptolens_ref.spatial import build_commitment, canonicalize_image_bytes, verify_spatial_proof
from cryptolens_ref.watermark import (
    OfflineProvenanceRegistry,
    OfflineTrustMarkOnnxBackend,
    decode_bitstream_trustmark,
    decode_locator_payload,
    encode_locator_payload,
    generate_random_locator_payload,
)
from cryptolens_ref.watermark.payload import _get_bch
from tests.test_m04_watermark_adversarial_and_unit import _ephemeral_ca_and_leaf, _sign_c2pa_png_bytes, _synth

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_m04_py_05_minimal_bch_subbyte_padding_reproducer():
    """Reproduces M04-PY-05: forged sub-byte padding bit where BCH syndrome succeeds (flips==1)."""
    pl = encode_locator_payload(1, 3, "000000000000", ecc_schema_id=1)
    bd = bytearray(int((pl.raw_bitstring + "000")[i : i + 8], 2) for i in range(0, 64, 8))
    bd[-1] |= 0x01  # flip padding bit 63 (non-zero trailing padding invariant violation)
    ecc = deepcopy(_get_bch(5)).encode(bd)
    assert (ecc[-1] & 0x1F) == 0, "Expected 0 truncated tail bits for clean reproducer"

    pkt_str = pl.raw_bitstring + "".join(format(x, "08b") for x in ecc)[:35] + "0001"
    pkt = np.array([float(int(c)) for c in pkt_str], dtype=np.float32)

    # Raw decode_bitstream_trustmark must fail closed (-1 bitflips) due to trailing zero-pad check
    _, ecc_ok, schema_id, bitflips = decode_bitstream_trustmark(pkt)
    assert schema_id == 1
    assert ecc_ok is False
    assert bitflips == -1


@pytest.mark.parametrize("bad_len", [0, 64, 99, 101])
def test_bch_canonical_lengths_and_reserved_fields(bad_len: int):
    _, ok, sid, flips = decode_bitstream_trustmark(np.zeros((bad_len,), dtype=np.float32))
    assert ok is False and sid == -1 and flips == -1

    with pytest.raises(ValueError, match="namespace_id"):
        encode_locator_payload(1, 0, "112233445566", ecc_schema_id=1)
    with pytest.raises(ValueError, match="protocol_version"):
        encode_locator_payload(2, 1, "112233445566", ecc_schema_id=1)


def test_registry_rejects_local_metadata_relabeling_even_when_sha256_recomputed(tmp_path: Path):
    """M05-T01 Security Audit: unkeyed SHA-256 index tampering CANNOT relabel a decoded locator."""
    chain_pem, ca_pem, key_pem = _ephemeral_ca_and_leaf("CRYPTOLENS M05 Registry Audit CA")
    pl_victim = encode_locator_payload(1, 1, "111122223333", ecc_schema_id=1)
    pl_attacker = encode_locator_payload(1, 1, "deadbeefcafe", ecc_schema_id=1)

    raw_a = io.BytesIO()
    _synth(128, 128, seed=10).save(raw_a, format="PNG")
    # Manifest 1: genuinely signed by trusted CA, NO c2pa.soft-binding assertion at all
    signed_no_sb = _sign_c2pa_png_bytes(raw_a.getvalue(), chain_pem, key_pem, soft_binding_value=None)
    # Manifest 2: genuinely signed by trusted CA, bound to pl_attacker (NOT pl_victim!)
    signed_other_sb = _sign_c2pa_png_bytes(
        raw_a.getvalue(), chain_pem, key_pem, soft_binding_value=pl_attacker.c2pa_soft_binding_value
    )

    reg = OfflineProvenanceRegistry(tmp_path / "reg")
    (reg.root / "manifests").mkdir(parents=True, exist_ok=True)
    p_no_sb = reg.root / "manifests" / "no_sb.png"
    p_other_sb = reg.root / "manifests" / "other_sb.png"
    p_no_sb.write_bytes(signed_no_sb)
    p_other_sb.write_bytes(signed_other_sb)

    # Attacker registers victim locator pointing to signed_no_sb (recomputes valid unkeyed record_sha256!)
    rec_no_sb = reg.register_record(
        payload=pl_victim,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q",
        watermark_model_sha256="sha256:" + "a" * 64,
        reference_asset_sha256="sha256:" + hashlib.sha256(signed_no_sb).hexdigest(),
        manifest_relpath="manifests/no_sb.png",
        creator_opt_in=True,
    )
    res_no_sb = reg.verify_recovered_record(
        rec_no_sb,
        candidate_asset_sha256=rec_no_sb["reference_asset_sha256"],
        trust_anchors_pem=ca_pem,
        expected_payload=pl_victim,
    )
    assert res_no_sb.recovery_status == "REGISTRY_INTEGRITY_FAILED"
    assert "registry.softBinding.missingSignedBinding" in res_no_sb.reference_validation_codes

    # Attacker relabels victim locator pointing to signed_other_sb whose signed soft-binding belongs to pl_attacker
    rec_swap = reg.register_record(
        payload=pl_victim,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q",
        watermark_model_sha256="sha256:" + "a" * 64,
        reference_asset_sha256="sha256:" + hashlib.sha256(signed_other_sb).hexdigest(),
        manifest_relpath="manifests/other_sb.png",
        creator_opt_in=True,
        allow_ambiguity_append=True,
    )
    res_swap = reg.verify_recovered_record(
        rec_swap,
        candidate_asset_sha256=rec_swap["reference_asset_sha256"],
        trust_anchors_pem=ca_pem,
        expected_payload=pl_victim,
    )
    assert res_swap.recovery_status == "REGISTRY_INTEGRITY_FAILED"
    assert "registry.softBinding.locatorMismatch" in res_swap.reference_validation_codes


def test_transplantation_and_resolution_attenuation_under_frozen_policy():
    if not (REPO_ROOT / "models" / "trustmark" / "encoder_Q.onnx").exists():
        pytest.skip("optional external TrustMark ONNX artifacts not present in CI")
    tm = OfflineTrustMarkOnnxBackend.from_lockfile(
        REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=5.794
    )
    pl = generate_random_locator_payload(1, 1)

    # 1. Resolution attenuation reproduction (256x256 vs 1024x1024 under frozen 5.794 threshold)
    im256 = _synth(256, 256, seed=77)
    im1024 = _synth(1024, 1024, seed=77)
    d256 = tm.decode(tm.encode(im256, pl, creator_opt_in=True), expected_bitstring=pl.raw_bitstring)
    d1024 = tm.decode(tm.encode(im1024, pl, creator_opt_in=True), expected_bitstring=pl.raw_bitstring)
    assert d256.detected is True
    assert d256.confidence_margin > d1024.confidence_margin

    # 2. Transplantation preserves spatial mismatch + watermark conflict cleanly
    victim_cover = _synth(256, 256, seed=201)
    victim_stego = tm.encode(victim_cover, pl, creator_opt_in=True)
    residual = np.asarray(victim_stego, dtype=np.int16) - np.asarray(victim_cover, dtype=np.int16)
    target_cover = _synth(256, 256, seed=202)
    forged = Image.fromarray(np.clip(np.asarray(target_cover, dtype=np.int16) + residual, 0, 255).astype(np.uint8))

    forged_dec = tm.decode(forged)
    assert forged_dec.detected is True and forged_dec.payload == pl

    # Compare forged image against authenticated target reference via spatial Merkle commitment
    t_buf = io.BytesIO()
    target_cover.save(t_buf, format="PNG")
    f_buf = io.BytesIO()
    forged.save(f_buf, format="PNG")
    t_canon = canonicalize_image_bytes(t_buf.getvalue(), "png")
    f_canon = canonicalize_image_bytes(f_buf.getvalue(), "png")
    ref_sha = "sha256:" + hashlib.sha256(t_canon.pixels).hexdigest()
    comm, leaves = build_commitment(t_canon, ref_sha, 64, 64)
    sp = verify_spatial_proof(
        f_canon,
        {"schema_version": "cryptolens.spatial_proof.v1", "commitment": comm, "proof_mode": "FULL_AUTHENTICATED_LEAVES", "leaf_hashes": leaves},
    )
    assert sp["mismatching_tile_count"] == 16

    env = ExecutionEnvironment("offline_strict", False, "m05-t01")
    cand_id = "sha256:" + hashlib.sha256(f_buf.getvalue()).hexdigest()
    rep = reconcile(
        [
            EvidenceRecord(
                evidence_id="sp-tx",
                evidence_source="cryptolens-spatial",
                evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                claim_type="spatial.merkle_proof",
                asset_id=cand_id,
                subject_region=SubjectRegion(scope="TILE_SET", tile_coords=[(0, 0)], reference_mode="FULL_LEAVES"),
                verification_status=VerificationStatus.INVALID,
                trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                observed_at="2026-12-11T13:00:00Z",
                algorithm_version="spatial-1.0",
                calibration=None,
                failure_reason="16/16 tiles mismatched",
                supporting_artifact_hashes={"input": cand_id},
                policy_version="1.0.0",
                execution_environment=env,
                limitations=["Transplanted image fails spatial Merkle binding."],
                attributes={"spatial_coverage": 1.0},
            ),
            EvidenceRecord(
                evidence_id="wm-tx",
                evidence_source="com.adobe.trustmark.Q",
                evidence_class=EvidenceClass.WATERMARK_OUTPUT,
                claim_type="watermark.soft_binding",
                asset_id=cand_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=VerificationStatus.VALID,
                trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                observed_at="2026-12-11T13:00:00Z",
                algorithm_version="trustmark-Q",
                calibration=CalibrationInfo(False, True, empirical_fpr=0.0),
                failure_reason=None,
                supporting_artifact_hashes={"input": cand_id},
                policy_version="1.0.0",
                execution_environment=env,
                limitations=["Watermark decoded locator."],
                attributes={"watermark_kind": "provenance_locator", "watermark_state": "RECOVERED_PROVENANCE_VALIDATED", "locator_hex": pl.locator_hex},
            ),
        ],
        PolicyConfig(policy_version="1.0.0", mode="offline_strict"),
    )
    assert rep["primary_summary"] == "SPATIAL_INTEGRITY_VIOLATION"
