"""Comprehensive schema, canonicalization, RFC 9162 Merkle proof, and reconciliation unit tests for M03."""

from __future__ import annotations

import hashlib
import io
import json
import struct
from dataclasses import replace
from pathlib import Path

import jsonschema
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
from cryptolens_ref.serialization import validate_report_dict
from cryptolens_ref.spatial import (
    CanonicalBounds,
    build_commitment,
    canonicalize_image_bytes,
    compute_merkle_root,
    generate_selective_proofs,
    largest_power_of_two_less_than,
    sha256_prefixed,
    verify_audit_path,
    verify_spatial_proof,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
COMM_SCHEMA = json.loads((REPO_ROOT / "schemas" / "spatial-commitment.v1.schema.json").read_text(encoding="utf-8"))
PROOF_SCHEMA = json.loads((REPO_ROOT / "schemas" / "spatial-proof.v1.schema.json").read_text(encoding="utf-8"))


def _proof_validator() -> jsonschema.Draft202012Validator:
    from referencing import Registry, Resource

    comm_res = Resource.from_contents(COMM_SCHEMA)
    reg = Registry().with_resource(COMM_SCHEMA["$id"], comm_res)
    return jsonschema.Draft202012Validator(PROOF_SCHEMA, registry=reg)


def _asymmetric_rgba(w: int = 32, h: int = 24) -> Image.Image:
    im = Image.new("RGBA", (w, h), (30, 60, 90, 255))
    px = im.load()
    # Asymmetric top-left vs bottom-right marker pixels
    for y in range(6):
        for x in range(8):
            px[x, y] = (250, 20, 40, 255)
    for y in range(h - 4, h):
        for x in range(w - 4, w):
            px[x, y] = (10, 230, 120, 255)
    return im


def _to_png(im: Image.Image) -> bytes:
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def _valid_commitment() -> dict:
    canon = canonicalize_image_bytes(_to_png(_asymmetric_rgba(32, 32)), "png")
    comm, _ = build_commitment(canon, "sha256:" + "a" * 64, 16, 16)
    return comm


# ---------------------------------------------------------------------------
# 1. Schema Validation Tests (spatial-commitment.v1 & spatial-proof.v1)
# ---------------------------------------------------------------------------


def test_commitment_schema_accepts_valid():
    jsonschema.Draft202012Validator(COMM_SCHEMA).validate(_valid_commitment())


@pytest.mark.parametrize(
    "mut_key,mut_val",
    [
        ("schema_version", "cryptolens.spatial_commitment.v2"),
        ("merkle_root", "sha256:nothex"),
        ("width", 0),
        ("exif_orientation_baked", 9),
        ("canonical_profile_id", "unknown-profile"),
        ("unexpected_field", True),
    ],
)
def test_commitment_schema_rejects_invalid(mut_key: str, mut_val):
    comm = _valid_commitment()
    comm[mut_key] = mut_val
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(COMM_SCHEMA).validate(comm)


def test_proof_schema_accepts_all_three_modes():
    canon = canonicalize_image_bytes(_to_png(_asymmetric_rgba(32, 32)), "png")
    ref_id = "sha256:" + "b" * 64
    comm, leaves = build_commitment(canon, ref_id, 16, 16)
    val = _proof_validator()

    val.validate({
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "ROOT_ONLY",
    })
    val.validate({
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    })
    sel = generate_selective_proofs(canon, ref_id, 16, 16, [(0, 0), (1, 1)])
    val.validate(sel)


@pytest.mark.parametrize(
    "case_name,mutator",
    [
        ("bad_mode", lambda b: b.__setitem__("proof_mode", "MAGIC_GUESS")),
        ("bad_side", lambda b: b["selective_proofs"][0]["audit_path"][0].__setitem__("side", "X")),
        ("negative_row", lambda b: b["selective_proofs"][0].__setitem__("row", -1)),
        ("extra_prop", lambda b: b["selective_proofs"][0].__setitem__("spoof", 1)),
        (
            "excessive_path",
            lambda b: b["selective_proofs"][0].__setitem__(
                "audit_path",
                [{"side": "R", "sibling_hash": "sha256:" + "1" * 64} for _ in range(33)],
            ),
        ),
    ],
)
def test_proof_schema_rejects_malformed_bundles(case_name: str, mutator):
    canon = canonicalize_image_bytes(_to_png(_asymmetric_rgba(32, 32)), "png")
    bundle = generate_selective_proofs(canon, "sha256:" + "c" * 64, 16, 16, [(0, 0)])
    mutator(bundle)
    with pytest.raises(jsonschema.ValidationError):
        _proof_validator().validate(bundle)


# ---------------------------------------------------------------------------
# 2. Canonicalization & Container Security Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("orientation", [1, 2, 3, 4, 5, 6, 7, 8])
def test_exif_orientations_baked_and_recorded(orientation: int):
    # Start with visual target image; apply inverse EXIF transform + tag so exif_transpose restores it.
    base = _asymmetric_rgba(32, 24)
    inverse_ops = {
        1: base,
        2: base.transpose(Image.Transpose.FLIP_LEFT_RIGHT),
        3: base.transpose(Image.Transpose.ROTATE_180),
        4: base.transpose(Image.Transpose.FLIP_TOP_BOTTOM),
        5: base.transpose(Image.Transpose.TRANSPOSE),
        6: base.transpose(Image.Transpose.ROTATE_90),
        7: base.transpose(Image.Transpose.TRANSVERSE),
        8: base.transpose(Image.Transpose.ROTATE_270),
    }
    encoded_im = inverse_ops[orientation]
    exif = Image.Exif()
    exif[0x0112] = orientation
    buf = io.BytesIO()
    encoded_im.save(buf, format="PNG", exif=exif)
    canon = canonicalize_image_bytes(buf.getvalue(), "png")
    assert canon.exif_orientation_baked == orientation
    assert (canon.width, canon.height) == (32, 24)
    assert canon.pixels == canonicalize_image_bytes(_to_png(base), "png").pixels


@pytest.mark.parametrize("mode", ["RGB", "L", "LA", "P"])
def test_color_mode_normalization_to_rgba8(mode: str):
    im = Image.new("RGB", (24, 24), (100, 100, 100))
    conv = im.convert(mode, palette=Image.Palette.ADAPTIVE, colors=1) if mode == "P" else im.convert(mode)
    canon = canonicalize_image_bytes(_to_png(conv), "png")
    assert canon.pixel_format == "RGBA8"
    assert len(canon.pixels) == 24 * 24 * 4
    # Opaque uniform pixel normalized identically across grayscale/RGB/adaptive palette
    assert canon.pixels[:4] == bytes([100, 100, 100, 255])


def test_non_premultiplied_transparent_rgb_preserved():
    im1 = Image.new("RGBA", (16, 16), (10, 20, 30, 0))
    im2 = Image.new("RGBA", (16, 16), (200, 10, 30, 0))
    c1 = canonicalize_image_bytes(_to_png(im1), "png")
    c2 = canonicalize_image_bytes(_to_png(im2), "png")
    assert c1.pixels != c2.pixels
    comm1, _ = build_commitment(c1, "sha256:" + "d" * 64, 16, 16)
    comm2, _ = build_commitment(c2, "sha256:" + "d" * 64, 16, 16)
    assert comm1["merkle_root"] != comm2["merkle_root"]


def test_predecode_rejects_png_ihdr_bomb_and_apng_and_mismatches():
    # Synthetic IHDR claiming 50000x50000 inside tiny file
    ihdr_body = struct.pack(">IIBBBBB", 50000, 50000, 8, 6, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_body)) + b"IHDR" + ihdr_body + b"\x00\x00\x00\x00"
    iend = struct.pack(">I", 0) + b"IEND\xae\x42\x60\x82"
    bomb_png = b"\x89PNG\r\n\x1a\n" + ihdr + iend
    with pytest.raises(ValueError, match="pixel bomb"):
        canonicalize_image_bytes(bomb_png, "png")

    # APNG acTL chunk rejected pre-decode
    valid_png = _to_png(_asymmetric_rgba(24, 24))
    actl_payload = struct.pack(">II", 2, 0)
    actl_chunk = struct.pack(">I", len(actl_payload)) + b"acTL" + actl_payload + b"\x00\x00\x00\x00"
    apng = valid_png[:33] + actl_chunk + valid_png[33:]
    with pytest.raises(ValueError, match="Animated PNG"):
        canonicalize_image_bytes(apng, "png")

    # Extension mismatch, unsupported format, small image, empty
    with pytest.raises(ValueError, match="Extension"):
        canonicalize_image_bytes(valid_png, "jpg")
    with pytest.raises(ValueError, match="Unsupported"):
        canonicalize_image_bytes(valid_png, "bmp")
    with pytest.raises(ValueError, match="below min_dimension_px"):
        canonicalize_image_bytes(_to_png(Image.new("RGBA", (8, 8))), "png")
    with pytest.raises(ValueError, match="File length"):
        canonicalize_image_bytes(b"", "png")


# ---------------------------------------------------------------------------
# 3. RFC 9162 Merkle Split & Verification Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("n_leaves", [1, 2, 3, 4, 5, 7, 8, 9, 13, 17, 31])
def test_rfc9162_odd_and_power_of_two_all_leaf_proofs(n_leaves: int):
    # Create an image with exactly n_leaves x 1 tiles of size 16x16
    canon = canonicalize_image_bytes(_to_png(Image.new("RGBA", (16 * n_leaves, 16), (12, 34, 56, 255))), "png")
    ref_id = "sha256:" + "e" * 64
    coords = [(0, c) for c in range(n_leaves)]
    bundle = generate_selective_proofs(canon, ref_id, 16, 16, coords)
    res = verify_spatial_proof(canon, bundle)
    assert res["total_tiles"] == n_leaves
    assert res["matching_tile_count"] == n_leaves
    assert res["spatial_coverage"] == pytest.approx(1.0)

    if n_leaves >= 2:
        k = largest_power_of_two_less_than(n_leaves)
        assert k < n_leaves and (k & (k - 1)) == 0 and 2 * k >= n_leaves

        # Tamper audit path side on last leaf -> must fail proof
        bad_bundle = generate_selective_proofs(canon, ref_id, 16, 16, [(0, n_leaves - 1)])
        side = bad_bundle["selective_proofs"][0]["audit_path"][0]["side"]
        bad_bundle["selective_proofs"][0]["audit_path"][0]["side"] = "L" if side == "R" else "R"
        bad_res = verify_spatial_proof(canon, bad_bundle)
        assert bad_res["invalid_proof_count"] == 1
        assert bad_res["mismatching_tile_count"] == 0


def test_verify_spatial_proof_security_edge_cases():
    canon = canonicalize_image_bytes(_to_png(_asymmetric_rgba(32, 32)), "png")
    ref_id = "sha256:" + "f" * 64
    comm, leaves = build_commitment(canon, ref_id, 16, 16)

    # Incompatible candidate geometry -> unknown tiles, 0 coverage, geometry_compatible=False
    cropped = canonicalize_image_bytes(_to_png(_asymmetric_rgba(32, 16)), "png")
    geom_res = verify_spatial_proof(cropped, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    })
    assert geom_res["geometry_compatible"] is False
    assert geom_res["unknown_tile_count"] == 4

    # Corrupt root with valid-looking leaf_hashes -> INVALID_PROOF (all tiles), not mismatch
    bad_comm = dict(comm, merkle_root="sha256:" + "0" * 64)
    full_bad = verify_spatial_proof(canon, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": bad_comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": leaves,
    })
    assert full_bad["invalid_proof_count"] == 4
    assert full_bad["mismatching_tile_count"] == 0

    # Duplicate selective coordinate rejected
    sel = generate_selective_proofs(canon, ref_id, 16, 16, [(0, 0)])
    sel["selective_proofs"].append(sel["selective_proofs"][0])
    with pytest.raises(ValueError, match="Duplicate"):
        verify_spatial_proof(canon, sel)


# ---------------------------------------------------------------------------
# 4. M03-T10 Reconciliation Parity Edge Tests
# ---------------------------------------------------------------------------


def _mk_env() -> ExecutionEnvironment:
    return ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-3.14-ref")


def test_reconcile_whole_asset_spatial_conflict_and_same_class_conflict():
    asset = "sha256:" + "1" * 64
    env = _mk_env()
    pol = PolicyConfig(policy_version="1.0.0", mode="offline_strict")

    c2pa_ok = EvidenceRecord(
        evidence_id="c2pa-bind",
        evidence_source="c2pa-rs",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.asset_binding",
        asset_id=asset,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
        observed_at="2026-12-09T12:00:00Z",
        algorithm_version="c2pa-0.92.5",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={"input": asset},
        policy_version="1.0.0",
        execution_environment=env,
        limitations=["Offline cryptographic verification without revocation lookup."],
    )
    sp_bad = EvidenceRecord(
        evidence_id="sp-whole-bad",
        evidence_source="cryptolens-spatial",
        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
        claim_type="spatial.merkle_proof",
        asset_id=asset,
        subject_region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES"),
        verification_status=VerificationStatus.INVALID,
        trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
        observed_at="2026-12-09T12:00:00Z",
        algorithm_version="cryptolens.spatial.merkle.v1",
        calibration=None,
        failure_reason="Tile mismatch detected.",
        supporting_artifact_hashes={"input": asset},
        policy_version="1.0.0",
        execution_environment=env,
        limitations=["Full leaves compared."],
    )
    sp_ok = replace(sp_bad, evidence_id="sp-whole-ok", verification_status=VerificationStatus.VALID, failure_reason=None)
    passive_clean = EvidenceRecord(
        evidence_id="pf-clean",
        evidence_source="passive-ref",
        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
        claim_type="forensic.tamper_map",
        asset_id=asset,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID,
        trust_status=TrustStatus.NOT_APPLICABLE,
        observed_at="2026-12-09T12:00:00Z",
        algorithm_version="passive-v1",
        calibration=CalibrationInfo(is_probabilistic=True, calibrated=True, score=0.05, threshold_applied=0.5),
        failure_reason=None,
        supporting_artifact_hashes={"input": asset},
        policy_version="1.0.0",
        execution_environment=env,
        limitations=["Calibrated synthetic threshold."],
    )

    rep = reconcile([c2pa_ok, sp_bad, sp_ok, passive_clean], pol)
    validate_report_dict(rep)
    codes = {c["conflict_code"] for c in rep["conflicts"]}
    assert "CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE" in codes
    assert "CF-06_CONFLICTING_SAME_CLASS_RECORDS" in codes
    assert "CONFLICTING_EVIDENCE" in rep["summary_labels"]
