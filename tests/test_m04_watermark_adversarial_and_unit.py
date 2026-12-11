"""Comprehensive Mission 04 Watermark Unit, Schema, Adversarial Protocol, ONNX Parity & Property Tests (`M04-T16`)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import socket
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from hypothesis import given, settings
import hypothesis.strategies as st
import jsonschema
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter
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
from cryptolens_ref.watermark import (
    ClassicalDctQimBackend,
    OfflineProvenanceRegistry,
    OfflineTrustMarkOnnxBackend,
    TRUSTMARK_SCHEMAS,
    WatermarkDecodeResult,
    decode_bitstream_trustmark,
    decode_locator_payload,
    encode_bitstream_trustmark,
    encode_locator_payload,
    generate_random_locator_payload,
    normalize_watermark_observations,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PL_SCHEMA = json.loads((REPO_ROOT / "schemas" / "watermark-payload.v1.schema.json").read_text(encoding="utf-8"))
REG_SCHEMA = json.loads((REPO_ROOT / "schemas" / "watermark-registry-record.v1.schema.json").read_text(encoding="utf-8"))
ASSET_ZERO = "sha256:" + "0" * 64
ASSET_ONE = "sha256:" + "1" * 64


@pytest.fixture(scope="module")
def trustmark_backend() -> OfflineTrustMarkOnnxBackend:
    if not (REPO_ROOT / "models" / "trustmark" / "encoder_Q.onnx").exists():
        pytest.skip("optional external TrustMark ONNX artifacts not present in CI")
    return OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)


def _synth(w: int = 256, h: int = 256, seed: int = 42) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    arr = np.zeros((h, w, 3), dtype=np.float32)
    arr[:, :, 0] = 115 + 55 * np.sin(xx / 15.0) + rng.normal(0, 10, (h, w))
    arr[:, :, 1] = 120 + 50 * np.cos(yy / 17.0) + rng.normal(0, 10, (h, w))
    arr[:, :, 2] = 108 + 45 * np.sin((xx + yy) / 21.0) + rng.normal(0, 10, (h, w))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def _env() -> ExecutionEnvironment:
    return ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="python-m04-test")


# ---------------------------------------------------------------------------
# 1. Payload Protocol, BCH ECC Schemas 0..3 & JSON Schema Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("schema_id", [0, 1, 2, 3])
def test_payload_and_bch_ecc_roundtrip_across_all_trustmark_schemas(schema_id: int):
    pl = generate_random_locator_payload(namespace_id=3, ecc_schema_id=schema_id)
    jsonschema.Draft202012Validator(PL_SCHEMA).validate(pl.to_dict())
    pkt = pl.to_bch_packet()
    t_max = TRUSTMARK_SCHEMAS[schema_id]["t"]
    # Corrupt exact max t bits cleanly -> recovers exact original locator
    corrupt = pkt.copy()
    for i in range(t_max):
        corrupt[i * 3 + 1] = 1.0 - corrupt[i * 3 + 1]
    dec, ok, ver = decode_locator_payload(corrupt)
    assert ok is True and ver == 1
    assert dec is not None and dec.locator_hex == pl.locator_hex

    # Flip one more bit (t_max + 1) -> must fail ECC
    corrupt[(t_max + 1) * 3 + 1] = 1.0 - corrupt[(t_max + 1) * 3 + 1]
    dec_bad, ok_bad, _ = decode_locator_payload(corrupt)
    assert ok_bad is False and dec_bad is None


@pytest.mark.parametrize(
    "bad_key,bad_val",
    [
        ("schema_version", "wrong"),
        ("protocol_version", 2),
        ("namespace_id", 0),
        ("locator_hex", "xyz"),
        ("trustmark_ecc_schema_id", 7),
        ("bit_length", 100),
        ("raw_bitstring", "0101"),
        ("extra_prop", True),
    ],
)
def test_payload_schema_rejects_malformed_fields(bad_key: str, bad_val):
    doc = generate_random_locator_payload(1, 1).to_dict()
    doc[bad_key] = bad_val
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(PL_SCHEMA).validate(doc)


def test_bch_rejects_aliased_version_bits_wrong_length_and_padding_corruption():
    pl = encode_locator_payload(1, 1, "aabbccddeeff", ecc_schema_id=1)
    pkt = pl.to_bch_packet()
    # Flip upper trailer bit (bit 96) so version is 8+1=9 instead of 1 -> must NOT alias to schema 1
    aliased = pkt.copy()
    aliased[96] = 1.0 - aliased[96]
    _, ok, _ = decode_locator_payload(aliased)
    assert ok is False

    # Wrong packet length != 100 rejected
    _, ok99, schema_bad, _ = decode_bitstream_trustmark(pkt[:99])
    assert ok99 is False and schema_bad == -1

    # Invalid locator hex characters rejected
    with pytest.raises(ValueError, match="Invalid hex"):
        encode_locator_payload(1, 1, "zzzzzzzzzzzz", ecc_schema_id=1)
    # Wrong bit len
    with pytest.raises(ValueError, match="Expected 61 binary"):
        encode_bitstream_trustmark("0101", ecc_schema_id=1)


# ---------------------------------------------------------------------------
# 2. ONNX Governance, Bounds, Non-Finite Guards, Offline Isolation & Robustness
# ---------------------------------------------------------------------------


def test_onnx_contract_missing_lockfile_path_escape_and_strength_bounds(tmp_path: Path, trustmark_backend):
    lock = json.loads((REPO_ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    for art in lock["artifacts"]:
        assert art["onnx_contract"]["external_data_used"] is False
        assert art["onnx_contract"]["opsets"][0]["version"] == 17

    with pytest.raises(FileNotFoundError):
        OfflineTrustMarkOnnxBackend.from_lockfile(tmp_path / "missing.json", repo_root=REPO_ROOT)

    bad_escape = dict(lock)
    bad_escape["artifacts"] = [dict(lock["artifacts"][0], local_path="../../outside.onnx"), lock["artifacts"][1]]
    p_esc = tmp_path / "escape.json"
    p_esc.write_text(json.dumps(bad_escape), encoding="utf-8")
    with pytest.raises(ValueError, match="escapes"):
        OfflineTrustMarkOnnxBackend.from_lockfile(p_esc, repo_root=REPO_ROOT)

    pl = generate_random_locator_payload(1, 1)
    im = _synth(128, 128)
    with pytest.raises(ValueError, match="creator_opt_in"):
        trustmark_backend.encode(im, pl, creator_opt_in=False)
    for bad_s in (0.0, -1.0, float("nan"), float("inf"), 5.0):
        with pytest.raises(ValueError, match="strength"):
            trustmark_backend.encode(im, pl, strength=bad_s, creator_opt_in=True)
    with pytest.raises(ValueError, match="min_dimension_px"):
        trustmark_backend.encode(_synth(8, 8), pl, creator_opt_in=True)


def test_onnx_nan_and_unexpected_shape_logits_fail_closed(monkeypatch, trustmark_backend):
    im = _synth(128, 128)
    monkeypatch.setattr(trustmark_backend, "decode_raw_logits", lambda _img: np.full((100,), np.nan, dtype=np.float32))
    # NaN caught cleanly inside decode() without crash -> detected=False
    # Note: decode_raw_logits normally raises ValueError; verify BOTH direct ValueError and decode() handling:
    monkeypatch.undo()
    monkeypatch.setattr(trustmark_backend._dec_sess, "run", lambda *_a, **_k: [np.full((1, 100), np.nan, dtype=np.float32)])
    res_nan = trustmark_backend.decode(im)
    assert res_nan.detected is False
    assert "ANALYSIS_FAILED" in res_nan.status_detail

    monkeypatch.setattr(trustmark_backend._dec_sess, "run", lambda *_a, **_k: [np.zeros((1, 50), dtype=np.float32)])
    res_shape = trustmark_backend.decode(im)
    assert res_shape.detected is False
    assert "UNEXPECTED_OUTPUT_SHAPE" in res_shape.status_detail


def test_onnx_zero_network_egress_under_socket_block(monkeypatch):
    if not (REPO_ROOT / "models" / "trustmark" / "encoder_Q.onnx").exists():
        pytest.skip("optional external TrustMark ONNX artifacts not present in CI")
    def _deny_net(*_a, **_k):
        raise AssertionError("Network socket access attempted during offline watermark execution")

    monkeypatch.setattr(socket, "socket", _deny_net)
    tm = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)
    pl = generate_random_locator_payload(1, 1)
    stego = tm.encode(_synth(256, 256), pl, creator_opt_in=True)
    dec = tm.decode(stego)
    assert dec.detected is True and dec.payload == pl


def test_trustmark_aspect_ratio_banner_and_rgba_alpha_preserved(trustmark_backend):
    pl = generate_random_locator_payload(1, 1)
    wide = _synth(480, 160, seed=55).convert("RGBA")
    wide.putalpha(200)
    stego = trustmark_backend.encode(wide, pl, creator_opt_in=True)
    assert stego.mode == "RGBA" and stego.size == (480, 160)
    assert int(np.asarray(stego)[:, :, 3][0, 0]) == 200
    dec = trustmark_backend.decode(stego)
    assert dec.detected is True and dec.payload == pl


@pytest.mark.parametrize(
    "transform_name,fn",
    [
        ("jpeg_q75", lambda im: Image.open(io.BytesIO(_save_bytes(im, "JPEG", quality=75)))),
        ("webp_q80", lambda im: Image.open(io.BytesIO(_save_bytes(im, "WEBP", quality=80)))),
        ("scale_70", lambda im: im.resize((180, 180), Image.BILINEAR).resize(im.size, Image.BILINEAR)),
        ("center_crop_85", lambda im: im.crop((19, 19, 237, 237))),
        ("brightness_115", lambda im: ImageEnhance.Brightness(im).enhance(1.15)),
        ("blur_08", lambda im: im.filter(ImageFilter.GaussianBlur(0.8))),
    ],
)
def test_trustmark_survives_controlled_pilot_transforms(trustmark_backend, transform_name: str, fn):
    pl = generate_random_locator_payload(1, 1)
    stego = trustmark_backend.encode(_synth(256, 256, seed=88), pl, creator_opt_in=True)
    attacked = fn(stego)
    dec = trustmark_backend.decode(attacked, expected_bitstring=pl.raw_bitstring)
    assert dec.detected is True, f"Failed recovery under {transform_name}: {dec}"
    assert dec.payload == pl


def _save_bytes(im: Image.Image, fmt: str, **kw) -> bytes:
    buf = io.BytesIO()
    im.convert("RGB").save(buf, format=fmt, **kw)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 3. Classical DCT-QIM Baseline & Offline Registry Edge Security Tests
# ---------------------------------------------------------------------------


def test_classical_dct_qim_edge_inputs_and_invalid_configs():
    with pytest.raises(ValueError, match="delta"):
        ClassicalDctQimBackend(delta=0.0)
    dct = ClassicalDctQimBackend(delta=28.0)
    pl61 = encode_locator_payload(1, 2, "0123456789ab", ecc_schema_id=1)
    pl40 = encode_locator_payload(1, 2, "01234567", ecc_schema_id=0)
    with pytest.raises(ValueError, match="61-bit"):
        dct.encode(_synth(128, 128), pl40)

    rgba = _synth(128, 128).convert("RGBA")
    rgba.putalpha(180)
    wm_rgba = dct.encode(rgba, pl61)
    assert wm_rgba.mode == "RGBA" and int(np.asarray(wm_rgba)[:, :, 3][0, 0]) == 180
    dec_rgba = dct.decode(wm_rgba)
    assert dec_rgba.detected is True and dec_rgba.payload == pl61

    # Small image decode returns explicit unsupported state cleanly
    dec_small = dct.decode(_synth(32, 32))
    assert dec_small.detected is False and "UNSUPPORTED" in dec_small.status_detail


def test_registry_tampering_integrity_mismatch_and_invalid_c2pa_fail_closed(tmp_path: Path):
    reg = OfflineProvenanceRegistry(tmp_path / "reg")
    pl = encode_locator_payload(1, 1, "cafebabe0001", ecc_schema_id=1)
    mf = tmp_path / "reg" / "manifests" / "bad.png"
    mf.parent.mkdir(parents=True, exist_ok=True)
    mf.write_bytes(_save_bytes(_synth(64, 64), "PNG"))

    rec = reg.register_record(
        payload=pl,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ASSET_ONE,
        manifest_relpath="manifests/bad.png",
        creator_opt_in=True,
    )
    jsonschema.Draft202012Validator(REG_SCHEMA).validate(rec)

    # Unsigned file referenced as manifest fails C2PA Reader / REGISTRY_INTEGRITY_FAILED
    bad_ver = reg.verify_recovered_record(rec, candidate_asset_sha256=ASSET_ONE)
    assert bad_ver.recovery_status == "REGISTRY_INTEGRITY_FAILED"

    # Mutate file on disk -> manifestDigest mismatch detected cleanly
    mf.write_bytes(b"corrupted")
    disk_ver = reg.verify_recovered_record(rec, candidate_asset_sha256=ASSET_ONE)
    assert disk_ver.recovery_status == "REGISTRY_INTEGRITY_FAILED"

    # Corrupt record_sha256 in index JSON -> lookup flags CORRUPTED_RECORD
    idx_data = json.loads(reg.index_path.read_text(encoding="utf-8"))
    idx_data["records"][0]["reference_asset_sha256"] = ASSET_ZERO
    reg.index_path.write_text(json.dumps(idx_data), encoding="utf-8")
    assert reg.lookup(pl).resolution_status == "CORRUPTED_RECORD"

    # Invalid JSON in registry_index.v1.json -> CORRUPTED_RECORD
    reg.index_path.write_text("{broken json", encoding="utf-8")
    assert reg.lookup(pl).resolution_status == "CORRUPTED_RECORD"

    # creator_opt_in=False refused
    with pytest.raises(ValueError, match="creator_opt_in"):
        reg.register_record(
            payload=pl,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="v1",
            watermark_model_sha256=ASSET_ONE,
            reference_asset_sha256=ASSET_ONE,
            manifest_relpath="manifests/bad.png",
            creator_opt_in=False,
        )


# ---------------------------------------------------------------------------
# 4. Adversarial Hybrid Evidence Scenarios (A..K, M04-T14) & Property Tests
# ---------------------------------------------------------------------------


def _c2pa_fact(eid: str, status: VerificationStatus, trust: TrustStatus, declared_loc: str | None = None) -> EvidenceRecord:
    attrs = {"declared_soft_binding_locator": declared_loc} if declared_loc else {}
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="c2pa-rs",
        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
        claim_type="c2pa.asset_binding",
        asset_id=ASSET_ONE,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=status,
        trust_status=trust,
        observed_at="2026-12-09T14:00:00Z",
        algorithm_version="c2pa-0.92.5",
        calibration=None,
        failure_reason=None if status == VerificationStatus.VALID else "mismatch",
        supporting_artifact_hashes={"input": ASSET_ONE},
        policy_version="1.0.0",
        execution_environment=_env(),
        limitations=["Offline C2PA verification."],
        attributes=attrs,
    )


def _c2pa_trust(eid: str, trust: TrustStatus) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="c2pa-rs",
        evidence_class=EvidenceClass.TRUST_POLICY_OBSERVATION,
        claim_type="c2pa.trust_policy",
        asset_id=ASSET_ONE,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=VerificationStatus.VALID if trust == TrustStatus.TRUSTED_OFFLINE_UNCHECKED else VerificationStatus.INVALID,
        trust_status=trust,
        observed_at="2026-12-09T14:00:00Z",
        algorithm_version="c2pa-0.92.5",
        calibration=None,
        failure_reason=None,
        supporting_artifact_hashes={"input": ASSET_ONE},
        policy_version="1.0.0",
        execution_environment=_env(),
        limitations=["Trust anchor evaluated."],
    )


@pytest.mark.parametrize(
    "scenario_id,wm_state,c2pa_valid,declared_loc,decoded_loc,spatial_invalid,expected_summary,expected_conflict",
    [
        ("SCEN-A-valid-match", "RECOVERED_PROVENANCE_VALIDATED", True, "112233445566", "112233445566", False, "VERIFIED_PROVENANCE", None),
        ("SCEN-B-locator-clash", "WATERMARK_DETECTED", True, "112233445566", "999999999999", False, "CONFLICTING_EVIDENCE", "CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH"),
        ("SCEN-C-missing-c2pa-unres", "IDENTIFIER_UNRESOLVED", None, None, "112233445566", False, "NO_PROVENANCE", None),
        ("SCEN-D-missing-c2pa-recov", "RECOVERED_PROVENANCE_VALIDATED", None, None, "112233445566", False, "NO_PROVENANCE", None),
        ("SCEN-E-bad-cand-binding", "CURRENT_ASSET_BINDING_MISMATCH", False, None, "112233445566", False, "INVALID_PROVENANCE", "CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM"),
        ("SCEN-F-untrusted-wm-rec", "REFERENCE_RECORD_UNTRUSTED", None, None, "112233445566", False, "UNTRUSTED_SIGNER", None),
        ("SCEN-G-wm-absent-c2pa-ok", "WATERMARK_NOT_DETECTED", True, None, None, False, "VERIFIED_PROVENANCE", None),
        ("SCEN-H-ambiguous-wm", "IDENTIFIER_AMBIGUOUS", None, None, "112233445566", False, "NO_PROVENANCE", None),
        ("SCEN-I-spatial-break-vs-wm", "RECOVERED_PROVENANCE_VALIDATED", None, None, "112233445566", True, "SPATIAL_INTEGRITY_VIOLATION", None),
        ("SCEN-J-wm-fail-preserves-c2pa", "WATERMARK_ANALYSIS_UNAVAILABLE", True, None, None, False, "VERIFIED_PROVENANCE", None),
    ],
)
def test_m04_reconciliation_scenarios_a_through_j(
    scenario_id: str,
    wm_state: str,
    c2pa_valid: bool | None,
    declared_loc: str | None,
    decoded_loc: str | None,
    spatial_invalid: bool,
    expected_summary: str,
    expected_conflict: str | None,
):
    recs: list[EvidenceRecord] = []
    if c2pa_valid is True:
        recs.append(_c2pa_fact("c2pa-f", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, declared_loc))
        recs.append(_c2pa_trust("c2pa-t", TrustStatus.TRUSTED_OFFLINE_UNCHECKED))
    elif c2pa_valid is False:
        recs.append(_c2pa_fact("c2pa-f", VerificationStatus.INVALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, declared_loc))
        recs.append(_c2pa_trust("c2pa-t", TrustStatus.TRUSTED_OFFLINE_UNCHECKED))
    else:
        recs.append(_c2pa_fact("c2pa-abs", VerificationStatus.ABSENT, TrustStatus.NOT_APPLICABLE))

    if spatial_invalid:
        recs.append(EvidenceRecord(
            evidence_id="sp-fail",
            evidence_source="cryptolens-spatial",
            evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
            claim_type="spatial.merkle_proof",
            asset_id=ASSET_ONE,
            subject_region=SubjectRegion(scope="TILE_SET", reference_mode="FULL_LEAVES", tile_coords=((0, 0),)),
            verification_status=VerificationStatus.INVALID,
            trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
            observed_at="2026-12-09T14:00:00Z",
            algorithm_version="cryptolens.spatial.merkle.v1",
            calibration=None,
            failure_reason="Tile 0,0 mismatch",
            supporting_artifact_hashes={"input": ASSET_ONE},
            policy_version="1.0.0",
            execution_environment=_env(),
            limitations=["Full leaf mismatch."],
        ))

    if wm_state == "WATERMARK_NOT_DETECTED":
        wm_status, wm_trust = VerificationStatus.ABSENT, TrustStatus.NOT_APPLICABLE
    elif wm_state == "WATERMARK_ANALYSIS_UNAVAILABLE":
        wm_status, wm_trust = VerificationStatus.FAILED, TrustStatus.NOT_APPLICABLE
    else:
        wm_status = VerificationStatus.VALID
        wm_trust = TrustStatus.UNTRUSTED if wm_state == "REFERENCE_RECORD_UNTRUSTED" else TrustStatus.TRUSTED_OFFLINE_UNCHECKED

    attrs = {"watermark_state": wm_state, "watermark_kind": "provenance_locator"}
    if decoded_loc:
        attrs["locator_hex"] = decoded_loc
    recs.append(EvidenceRecord(
        evidence_id="wm-obs",
        evidence_source="com.adobe.trustmark.Q",
        evidence_class=EvidenceClass.WATERMARK_OUTPUT,
        claim_type="watermark.soft_binding",
        asset_id=ASSET_ONE,
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=wm_status,
        trust_status=wm_trust,
        observed_at="2026-12-09T14:00:00Z",
        algorithm_version="trustmark-Q",
        calibration=CalibrationInfo(is_probabilistic=False, calibrated=True, empirical_fpr=0.0),
        failure_reason="fail" if wm_status == VerificationStatus.FAILED else None,
        supporting_artifact_hashes={"input": ASSET_ONE},
        policy_version="1.0.0",
        execution_environment=_env(),
        limitations=["Watermark test observation."],
        attributes=attrs,
    ))

    rep = reconcile(recs, PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
    validate_report_dict(rep)
    assert rep["primary_summary"] == expected_summary, f"{scenario_id} failed: {rep}"
    codes = {c["conflict_code"] for c in rep["conflicts"]}
    if expected_conflict:
        assert expected_conflict in codes


def test_scenario_k_declared_ai_c2pa_plus_matching_ai_watermark_non_conflicting():
    recs = [
        _c2pa_fact("c2pa-f", VerificationStatus.VALID, TrustStatus.TRUSTED_OFFLINE_UNCHECKED, "aaaa1111bbbb"),
        _c2pa_trust("c2pa-t", TrustStatus.TRUSTED_OFFLINE_UNCHECKED),
        EvidenceRecord(
            evidence_id="c2pa-ai-decl",
            evidence_source="c2pa-rs",
            evidence_class=EvidenceClass.SIGNER_ASSERTION,
            claim_type="c2pa.actions.digital_source_type",
            asset_id=ASSET_ONE,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
            observed_at="2026-12-09T14:00:00Z",
            algorithm_version="c2pa-0.92.5",
            calibration=None,
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET_ONE},
            policy_version="1.0.0",
            execution_environment=_env(),
            limitations=["Declared AI media."],
            attributes={"digital_source_type": "trainedAlgorithmicMedia"},
        ),
        EvidenceRecord(
            evidence_id="wm-ai",
            evidence_source="com.adobe.trustmark.Q",
            evidence_class=EvidenceClass.WATERMARK_OUTPUT,
            claim_type="watermark.soft_binding",
            asset_id=ASSET_ONE,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
            observed_at="2026-12-09T14:00:00Z",
            algorithm_version="trustmark-Q",
            calibration=CalibrationInfo(is_probabilistic=False, calibrated=True, empirical_fpr=0.0),
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET_ONE},
            policy_version="1.0.0",
            execution_environment=_env(),
            limitations=["AI watermark present."],
            attributes={"watermark_kind": "ai_generated", "watermark_state": "WATERMARK_DETECTED", "locator_hex": "aaaa1111bbbb"},
        ),
    ]
    rep = reconcile(recs, PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
    validate_report_dict(rep)
    assert rep["primary_summary"] == "VERIFIED_PROVENANCE"
    assert rep["axes"]["watermark_evidence"] == "AI_WATERMARK_DETECTED"
    assert rep["conflicts"] == []


@settings(max_examples=25)
@given(ns=st.integers(min_value=1, max_value=511), loc=st.integers(min_value=0, max_value=(1 << 48) - 1))
def test_property_payload_roundtrip_and_ecc_bijection(ns: int, loc: int):
    pl = encode_locator_payload(1, ns, f"{loc:012x}", ecc_schema_id=1)
    pkt = pl.to_bch_packet()
    dec, ok, ver = decode_locator_payload(pkt)
    assert ok is True and ver == 1 and dec == pl


def test_normalize_watermark_observations_covers_all_diagnostic_branches(tmp_path: Path):
    env = _env()
    pl = encode_locator_payload(1, 2, "abcdef010203", ecc_schema_id=1)

    # 1. Operational UNSUPPORTED
    r_unsup = WatermarkDecodeResult(False, None, None, 0.0, -1, "com.adobe.trustmark.Q", "v1", "UNSUPPORTED_DIM")
    o1 = normalize_watermark_observations(asset_id=ASSET_ONE, decode_result=r_unsup, lookup_result=None, recovered_result=None, policy_version="1.0.0", env=env)
    assert o1[0].verification_status == VerificationStatus.UNSUPPORTED

    # 2. Ambiguous lookup normalization
    from cryptolens_ref.watermark import RegistryLookupResult, RecoveredProvenanceResult

    r_ok = WatermarkDecodeResult(True, pl, 0.0, 9.5, 0, "com.adobe.trustmark.Q", "v1", "WATERMARK_DETECTED")
    lu_amb = RegistryLookupResult("IDENTIFIER_AMBIGUOUS", ({"record_id": "sha256:" + "a" * 64}, {"record_id": "sha256:" + "b" * 64}), ())
    o2 = normalize_watermark_observations(asset_id=ASSET_ONE, decode_result=r_ok, lookup_result=lu_amb, recovered_result=None, policy_version="1.0.0", env=env)
    assert o2[0].attributes["watermark_state"] == "IDENTIFIER_AMBIGUOUS"

    # 3. Corrupted record normalization
    lu_bad = RegistryLookupResult("CORRUPTED_RECORD", (), ("corrupt",))
    o3 = normalize_watermark_observations(asset_id=ASSET_ONE, decode_result=r_ok, lookup_result=lu_bad, recovered_result=None, policy_version="1.0.0", env=env)
    assert o3[0].verification_status == VerificationStatus.FAILED

    # 4. Registry integrity failed recovered record
    lu_one = RegistryLookupResult("RESOLVED_SINGLE", ({"record_id": ASSET_ZERO, "reference_asset_sha256": ASSET_ZERO, "manifest_sha256": ASSET_ZERO},), ())
    rec_bad = RecoveredProvenanceResult("REGISTRY_INTEGRITY_FAILED", False, "UNTRUSTED", ("err",), False, ("bad",))
    o4 = normalize_watermark_observations(asset_id=ASSET_ONE, decode_result=r_ok, lookup_result=lu_one, recovered_result=rec_bad, policy_version="1.0.0", env=env)
    assert o4[0].verification_status == VerificationStatus.INVALID
    assert o4[0].attributes["watermark_state"] == "WATERMARK_PROVENANCE_CONFLICT"


# ---------------------------------------------------------------------------
# 5. Additional Security, Recovery, Calibration, Bounds & Classical Edge Tests
# ---------------------------------------------------------------------------


def _ephemeral_ca_and_leaf(org: str):
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{org} Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{org} Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=10))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    chain_pem = (
        leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    ).decode("utf-8")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("utf-8")
    return chain_pem, ca_pem, key_pem


def _sign_c2pa_png_bytes(img_bytes: bytes, chain_pem: str, key_pem: str, soft_binding_value: str | None = None) -> bytes:
    signer_info = c2pa.C2paSignerInfo(
        c2pa.C2paSigningAlg.ES256, chain_pem.encode("utf-8"), key_pem.encode("utf-8"), None
    )
    ctx = c2pa.Context(
        c2pa.Settings.from_dict(
            {"version": 1, "verify": {"verify_after_sign": False, "ocsp_fetch": False, "remote_manifest_fetch": False}}
        )
    )
    assertions = [
        {
            "label": "c2pa.actions.v2",
            "data": {
                "actions": [
                    {
                        "action": "c2pa.created",
                        "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
                    }
                ]
            },
        }
    ]
    if soft_binding_value is not None:
        assertions.append(
            {
                "label": "c2pa.soft-binding",
                "data": {"alg": "com.adobe.trustmark.Q", "blocks": [{"scope": {}, "value": soft_binding_value}]},
            }
        )
    manifest = {
        "claim_generator_info": [{"name": "CRYPTOLENS_TestSigner", "version": "0.4.0"}],
        "assertions": assertions,
    }
    out = io.BytesIO()
    with c2pa.Signer.from_info(signer_info) as signer:
        with c2pa.Builder(manifest, context=ctx) as builder:
            builder.sign(signer, "image/png", io.BytesIO(img_bytes), out)
    return out.getvalue()


def test_real_c2pa_recovered_record_validates_trusted_ca_vs_rogue_ca(tmp_path: Path):
    chain_a, ca_a, key_a = _ephemeral_ca_and_leaf("CRYPTOLENS Research Test A")
    _, ca_other, _ = _ephemeral_ca_and_leaf("Unrelated Other CA B")
    raw_png = _save_bytes(_synth(128, 128, seed=11), "PNG")
    pl = generate_random_locator_payload(1, 1)
    signed_png = _sign_c2pa_png_bytes(raw_png, chain_a, key_a, soft_binding_value=pl.c2pa_soft_binding_value)
    ref_sha = "sha256:" + hashlib.sha256(signed_png).hexdigest()

    reg = OfflineProvenanceRegistry(tmp_path / "reg")
    mf = reg.root / "manifests" / "ref.png"
    mf.parent.mkdir(parents=True, exist_ok=True)
    mf.write_bytes(signed_png)
    rec = reg.register_record(
        payload=pl,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ref_sha,
        manifest_relpath="manifests/ref.png",
        creator_opt_in=True,
    )

    # 1. Trusted CA + exact matching candidate -> RECOVERED_PROVENANCE_VALIDATED & candidate_matches_reference_bytes=True
    r_exact = reg.verify_recovered_record(rec, candidate_asset_sha256=ref_sha, trust_anchors_pem=ca_a, expected_payload=pl)
    assert r_exact.recovery_status == "RECOVERED_PROVENANCE_VALIDATED"
    assert r_exact.reference_sig_valid is True
    assert r_exact.reference_trust_status == "TRUSTED_OFFLINE_UNCHECKED"
    assert r_exact.candidate_matches_reference_bytes is True

    # 2. Trusted CA + stripped/recompressed candidate bytes -> candidate_matches_reference_bytes=False
    r_recomp = reg.verify_recovered_record(rec, candidate_asset_sha256=ASSET_ZERO, trust_anchors_pem=ca_a)
    assert r_recomp.recovery_status == "RECOVERED_PROVENANCE_VALIDATED"
    assert r_recomp.reference_sig_valid is True
    assert r_recomp.candidate_matches_reference_bytes is False

    # 3. Valid math against WRONG/rogue CA -> REFERENCE_RECORD_UNTRUSTED
    r_rogue = reg.verify_recovered_record(rec, candidate_asset_sha256=ref_sha, trust_anchors_pem=ca_other)
    assert r_rogue.recovery_status == "REFERENCE_RECORD_UNTRUSTED"
    assert r_rogue.reference_sig_valid is True
    assert r_rogue.reference_trust_status == "UNTRUSTED"

    # 4. No trust anchors provided -> REFERENCE_RECORD_UNTRUSTED (fail closed)
    r_no_ca = reg.verify_recovered_record(rec, candidate_asset_sha256=ref_sha, trust_anchors_pem=None)
    assert r_no_ca.recovery_status == "REFERENCE_RECORD_UNTRUSTED"


@pytest.mark.parametrize("bad_relpath", ["../outside.png", "..\\outside.png", "/etc/passwd", "C:\\temp\\a.png", "", "sub/../../escape.png"])
def test_registry_rejects_path_traversal_and_unsafe_paths(tmp_path: Path, bad_relpath: str):
    reg = OfflineProvenanceRegistry(tmp_path / "reg")
    pl = generate_random_locator_payload(1, 1)
    with pytest.raises(ValueError, match="Path traversal|escapes"):
        reg.register_record(
            payload=pl,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="trustmark-Q",
            watermark_model_sha256=ASSET_ONE,
            reference_asset_sha256=ASSET_ONE,
            manifest_relpath=bad_relpath,
            creator_opt_in=True,
        )


def test_registry_overwrite_prevention_idempotency_max_records_and_bundle_export(tmp_path: Path):
    reg = OfflineProvenanceRegistry(tmp_path / "reg", max_records=3, max_lookup_hits=2)
    mf1 = reg.root / "manifests" / "m1.png"
    mf2 = reg.root / "manifests" / "m2.png"
    mf1.parent.mkdir(parents=True, exist_ok=True)
    mf1.write_bytes(b"manifest-bytes-1")
    mf2.write_bytes(b"manifest-bytes-2")
    pl = encode_locator_payload(1, 4, "001122334455", ecc_schema_id=1)

    r1 = reg.register_record(
        payload=pl,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="v1",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ASSET_ONE,
        manifest_relpath="manifests/m1.png",
        creator_opt_in=True,
    )
    # Exact idempotent re-register returns identical record
    r1_dup = reg.register_record(
        payload=pl,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="v1",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ASSET_ONE,
        manifest_relpath="manifests/m1.png",
        creator_opt_in=True,
    )
    assert r1_dup["record_id"] == r1["record_id"]

    # Overwrite with different reference SHA refused unless allow_ambiguity_append=True
    with pytest.raises(ValueError, match="overwrite prevented"):
        reg.register_record(
            payload=pl,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="v1",
            watermark_model_sha256=ASSET_ONE,
            reference_asset_sha256=ASSET_ZERO,
            manifest_relpath="manifests/m2.png",
            creator_opt_in=True,
            allow_ambiguity_append=False,
        )

    # Allow explicit ambiguity append -> lookup reports IDENTIFIER_AMBIGUOUS
    reg.register_record(
        payload=pl,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="v1",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ASSET_ZERO,
        manifest_relpath="manifests/m2.png",
        creator_opt_in=True,
        allow_ambiguity_append=True,
    )
    lu = reg.lookup(pl)
    assert lu.resolution_status == "IDENTIFIER_AMBIGUOUS" and len(lu.records) == 2

    # Unresolved locator in different namespace
    assert reg.lookup(encode_locator_payload(1, 5, "001122334455", ecc_schema_id=1)).resolution_status == "IDENTIFIER_UNRESOLVED"

    # Bundle export writes portable manifest & index JSON
    bundle_out = tmp_path / "exported_bundle.json"
    reg.export_bundle(bundle_out)
    exported = json.loads(bundle_out.read_text(encoding="utf-8"))
    assert len(exported["records"]) == 2 and exported["schema_version"] == "cryptolens.watermark_registry_index.v1"

    # Capacity exhaustion check at max_records=3
    reg.register_record(
        payload=encode_locator_payload(1, 4, "66778899aabb", ecc_schema_id=1),
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="v1",
        watermark_model_sha256=ASSET_ONE,
        reference_asset_sha256=ASSET_ONE,
        manifest_relpath="manifests/m1.png",
        creator_opt_in=True,
    )
    with pytest.raises(ValueError, match="max_records"):
        reg.register_record(
            payload=encode_locator_payload(1, 4, "ccddeeff0011", ecc_schema_id=1),
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="v1",
            watermark_model_sha256=ASSET_ONE,
            reference_asset_sha256=ASSET_ONE,
            manifest_relpath="manifests/m1.png",
            creator_opt_in=True,
        )


@pytest.mark.parametrize("ecc_schema_id", [0, 1, 2, 3])
def test_real_trustmark_onnx_encode_decode_across_all_ecc_schemas(trustmark_backend, ecc_schema_id: int):
    pl = generate_random_locator_payload(namespace_id=2, ecc_schema_id=ecc_schema_id)
    cover = _synth(256, 256, seed=100 + ecc_schema_id)
    stego = trustmark_backend.encode(cover, pl, creator_opt_in=True)
    dec = trustmark_backend.decode(stego, expected_bitstring=pl.raw_bitstring)
    assert dec.detected is True
    assert dec.payload == pl
    assert dec.ber == 0.0
    assert dec.confidence_margin > 5.0


def test_trustmark_sha256_tamper_rejected_max_pixels_and_logit_threshold_cutoff(tmp_path: Path):
    if not (REPO_ROOT / "models" / "trustmark" / "encoder_Q.onnx").exists():
        pytest.skip("optional external TrustMark ONNX artifacts not present in CI")
    lock = json.loads((REPO_ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    bad_lock = dict(lock)
    bad_lock["artifacts"] = [dict(lock["artifacts"][0], sha256="sha256:" + "f" * 64), lock["artifacts"][1]]
    p_bad = tmp_path / "bad_sha.json"
    p_bad.write_text(json.dumps(bad_lock), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        OfflineTrustMarkOnnxBackend.from_lockfile(p_bad, repo_root=REPO_ROOT)

    # Huge calibrated threshold rejects genuine clean logits cleanly
    strict_tm = OfflineTrustMarkOnnxBackend.from_lockfile(
        REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=999.0
    )
    pl = generate_random_locator_payload(1, 1)
    stego = strict_tm.encode(_synth(256, 256, seed=9), pl, creator_opt_in=True)
    dec_strict = strict_tm.decode(stego)
    assert dec_strict.detected is False
    assert dec_strict.status_detail.startswith("BELOW_LOGIT_MARGIN_THRESHOLD")

    # Max pixels guard fails closed cleanly without huge memory allocation
    big = Image.new("RGB", (6000, 6000))
    dec_big = strict_tm.decode(big)
    assert dec_big.detected is False and "max_total_pixels" in dec_big.status_detail


@pytest.mark.parametrize(
    "hex_loc,ns_id",
    [
        ("000000000000", 1),
        ("ffffffffffff", 511),
        ("a5a5a5a5a5a5", 256),
        ("5a5a5a5a5a5a", 7),
    ],
)
def test_classical_dct_qim_extreme_payloads_and_grayscale_and_crop_failure(hex_loc: str, ns_id: int):
    dct = ClassicalDctQimBackend(delta=28.0)
    pl = encode_locator_payload(1, ns_id, hex_loc, ecc_schema_id=1)
    # Grayscale input converts cleanly and preserves watermark
    gray = _synth(128, 128, seed=77).convert("L")
    wm_gray = dct.encode(gray, pl)
    dec_gray = dct.decode(wm_gray, expected_bitstring=pl.raw_bitstring)
    assert dec_gray.detected is True and dec_gray.payload == pl and dec_gray.ber == 0.0

    # Unsynchronized crop misaligns fixed 8x8 DCT grid and fails clean recovery
    cropped = dct.encode(_synth(128, 128, seed=77), pl).crop((3, 5, 125, 123))
    dec_crop = dct.decode(cropped, expected_bitstring=pl.raw_bitstring)
    assert dec_crop.detected is False


@pytest.mark.parametrize("bad_ns", [0, -1, 512, True, "1"])
def test_payload_rejects_invalid_namespaces(bad_ns):
    with pytest.raises(ValueError, match="namespace_id"):
        encode_locator_payload(1, bad_ns, "112233445566", ecc_schema_id=1)


@pytest.mark.parametrize("bad_ver", [0, 2, 15, -1])
def test_payload_rejects_unsupported_protocol_versions(bad_ver: int):
    with pytest.raises(ValueError, match="protocol_version"):
        encode_locator_payload(bad_ver, 1, "112233445566", ecc_schema_id=1)


def test_reporting_unresolved_and_current_binding_mismatch_branches():
    env = _env()
    pl = encode_locator_payload(1, 2, "abcdef010203", ecc_schema_id=1)
    from cryptolens_ref.watermark import RegistryLookupResult, RecoveredProvenanceResult

    r_ok = WatermarkDecodeResult(True, pl, 0.0, 10.2, 0, "com.adobe.trustmark.Q", "v1", "WATERMARK_DETECTED")
    lu_unres = RegistryLookupResult("IDENTIFIER_UNRESOLVED", (), ())
    obs_unres = normalize_watermark_observations(
        asset_id=ASSET_ONE,
        decode_result=r_ok,
        lookup_result=lu_unres,
        recovered_result=None,
        policy_version="1.0.0",
        env=env,
    )
    assert obs_unres[0].attributes["watermark_state"] == "IDENTIFIER_UNRESOLVED"
    assert obs_unres[0].trust_status == TrustStatus.SELF_ASSERTED

    lu_one = RegistryLookupResult("RESOLVED_SINGLE", ({"record_id": ASSET_ZERO, "reference_asset_sha256": ASSET_ZERO, "manifest_sha256": ASSET_ZERO},), ())
    rec_mis = RecoveredProvenanceResult(
        "RECOVERED_PROVENANCE_VALIDATED",
        True,
        "TRUSTED_OFFLINE_UNCHECKED",
        (),
        False,
        (),
    )
    obs_mis = normalize_watermark_observations(
        asset_id=ASSET_ONE,
        decode_result=r_ok,
        lookup_result=lu_one,
        recovered_result=rec_mis,
        policy_version="1.0.0",
        env=env,
    )
    assert obs_mis[0].attributes["watermark_state"] == "CURRENT_ASSET_BINDING_MISMATCH"
    assert obs_mis[0].attributes["candidate_matches_reference_bytes"] is False
    assert obs_mis[0].trust_status == TrustStatus.TRUSTED_OFFLINE_UNCHECKED


def test_trustmark_odd_non_square_dimensions_roundtrip(trustmark_backend):
    pl = generate_random_locator_payload(namespace_id=5, ecc_schema_id=1)
    odd_im = _synth(193, 257, seed=314)
    stego = trustmark_backend.encode(odd_im, pl, creator_opt_in=True)
    assert stego.size == (193, 257)
    dec = trustmark_backend.decode(stego, expected_bitstring=pl.raw_bitstring)
    assert dec.detected is True and dec.payload == pl


def test_bch_decode_rejects_out_of_range_schema_id_and_truncated_input():
    arr_bad_schema = np.zeros((100,), dtype=np.float32)
    arr_bad_schema[-4:] = 1.0  # schema_id = 15 (not in TRUSTMARK_SCHEMAS)
    _, ok, schema_id, _ = decode_bitstream_trustmark(arr_bad_schema)
    assert ok is False and schema_id == 15

    with pytest.raises(ValueError, match="Unsupported schema"):
        encode_bitstream_trustmark("0" * 61, ecc_schema_id=7)


def test_bch_trailing_padding_injection_and_locator_only_uncorrectable_corruption():
    # 1. Kills trailing zero-padding bypass: compute ECC over sub-byte data with a 1 in bit 63 (padding bit),
    # then send the zero-padded 61 data bits -> BCH decodes 1 bitflip in the padding region, and padding check rejects it.
    from cryptolens_ref.watermark.payload import _get_bch

    pl = encode_locator_payload(1, 3, "000000000000", ecc_schema_id=1)
    pad_d = 3
    padded_bytes = bytearray(int((pl.raw_bitstring + "0" * pad_d)[i : i + 8], 2) for i in range(0, 64, 8))
    padded_bytes[-1] |= 0x01  # inject non-zero bit into sub-byte trailing padding
    ecc_forged = _get_bch(5).encode(padded_bytes)
    forged_ecc_bits = "".join(format(x, "08b") for x in ecc_forged)[:35]
    forged_pkt = np.array([float(int(c)) for c in (pl.raw_bitstring + forged_ecc_bits + "0001")], dtype=np.float32)
    _, ok_pad, _, flips_pad = decode_bitstream_trustmark(forged_pkt)
    assert ok_pad is False and flips_pad == -1

    # 2. Corrupt t_max + 1 = 6 bits strictly inside locator_hex (bits 20..32) keeping version=1 and ns=3 intact
    clean_pkt = pl.to_bch_packet()
    loc_corrupt = clean_pkt.copy()
    for pos in (20, 22, 24, 26, 28, 30):
        loc_corrupt[pos] = 1.0 - loc_corrupt[pos]
    dec_fail, ok_fail, _ = decode_locator_payload(loc_corrupt)
    assert ok_fail is False and dec_fail is None


def test_decode_raw_logits_direct_nan_raises_and_random_locator_validates_all_schemas(monkeypatch, trustmark_backend):
    for sid, spec in TRUSTMARK_SCHEMAS.items():
        pl = generate_random_locator_payload(namespace_id=1, ecc_schema_id=sid)
        assert len(pl.raw_bitstring) == spec["data_bits"]
        jsonschema.Draft202012Validator(PL_SCHEMA).validate(pl.to_dict())

    monkeypatch.setattr(trustmark_backend._dec_sess, "run", lambda *_a, **_k: [np.array([[np.inf] * 100], dtype=np.float32)])
    with pytest.raises(ValueError, match="non-finite"):
        trustmark_backend.decode_raw_logits(_synth(128, 128))


def test_registry_lookup_truncates_at_max_lookup_hits_with_explicit_warning(tmp_path: Path):
    reg = OfflineProvenanceRegistry(tmp_path / "reg", max_records=10, max_lookup_hits=2)
    mf = reg.root / "manifests" / "m.png"
    mf.parent.mkdir(parents=True, exist_ok=True)
    pl = encode_locator_payload(1, 2, "dead00112233", ecc_schema_id=1)
    for i in range(3):
        mf.write_bytes(f"manifest-{i}".encode("utf-8"))
        reg.register_record(
            payload=pl,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="v1",
            watermark_model_sha256=ASSET_ONE,
            reference_asset_sha256=f"sha256:{str(i) * 64}",
            manifest_relpath="manifests/m.png",
            creator_opt_in=True,
            allow_ambiguity_append=True,
        )
    lu = reg.lookup(pl)
    assert lu.resolution_status == "IDENTIFIER_AMBIGUOUS"
    assert len(lu.records) == 2
    assert any("max_lookup_hits" in w for w in lu.warnings)



def test_classical_dct_qim_rejects_oversized_and_undersized_images_cleanly():
    dct = ClassicalDctQimBackend(delta=28.0)
    pl = generate_random_locator_payload(1, 1)
    with pytest.raises(ValueError, match="max_total_pixels"):
        dct.encode(Image.new("RGB", (6000, 6000)), pl)
    with pytest.raises(ValueError, match="minimum classical baseline dimension"):
        dct.encode(_synth(32, 32), pl)


def test_reconciliation_high_fpr_watermark_without_c2pa_falls_back_cleanly():
    env = _env()
    recs = [
        EvidenceRecord(
            evidence_id="wm-high",
            evidence_source="com.adobe.trustmark.Q",
            evidence_class=EvidenceClass.WATERMARK_OUTPUT,
            claim_type="watermark.soft_binding",
            asset_id=ASSET_ONE,
            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
            verification_status=VerificationStatus.VALID,
            trust_status=TrustStatus.SELF_ASSERTED,
            observed_at="2026-12-09T14:00:00Z",
            algorithm_version="trustmark-Q",
            calibration=CalibrationInfo(is_probabilistic=False, calibrated=True, empirical_fpr=0.20),
            failure_reason=None,
            supporting_artifact_hashes={"input": ASSET_ONE},
            policy_version="1.0.0",
            execution_environment=env,
            limitations=["High empirical FPR test."],
            attributes={"watermark_kind": "provenance_locator", "watermark_state": "WATERMARK_DETECTED"},
        )
    ]
    rep = reconcile(recs, PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
    validate_report_dict(rep)
    assert rep["axes"]["watermark_evidence"] == "NO_WATERMARK_DETECTED"


