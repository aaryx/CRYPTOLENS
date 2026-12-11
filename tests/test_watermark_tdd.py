"""TDD tests for CRYPTOLENS Mission 04 Watermark Payload, BCH Codec, Classical Baseline,
Real TrustMark ONNX Inference, Offline Provenance Registry, and Reporting (`M04-T05..T08`, `T14`).
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import numpy as np
from PIL import Image
import pytest

from cryptolens_ref.watermark import (
    ClassicalDctQimBackend,
    OfflineProvenanceRegistry,
    OfflineTrustMarkOnnxBackend,
    decode_locator_payload,
    encode_locator_payload,
    generate_random_locator_payload,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _textured_image(w: int = 256, h: int = 256, seed: int = 42) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    base = np.zeros((h, w, 3), dtype=np.float32)
    base[:, :, 0] = 100 + 60 * np.sin(xx / 18.0) + rng.normal(0, 12, (h, w))
    base[:, :, 1] = 110 + 50 * np.cos(yy / 15.0) + rng.normal(0, 12, (h, w))
    base[:, :, 2] = 120 + 40 * np.sin((xx + yy) / 22.0) + rng.normal(0, 12, (h, w))
    return Image.fromarray(np.clip(base, 0, 255).astype(np.uint8), mode="RGB")


def test_payload_v1_roundtrip_schema_and_fail_closed_guards():
    payload = generate_random_locator_payload(namespace_id=7, ecc_schema_id=1)
    assert payload.protocol_version == 1
    assert payload.namespace_id == 7
    assert payload.bit_length == 61
    assert len(payload.locator_hex) == 12
    assert payload.c2pa_soft_binding_value.startswith("1*")

    packet = payload.to_bch_packet()
    assert packet.shape == (100,)
    # Flip 5 bits (max BCH_5 capacity) -> recovers cleanly
    corrupt = packet.copy()
    for idx in (2, 17, 31, 49, 77):
        corrupt[idx] = 1.0 - corrupt[idx]
    decoded, ok, ver = decode_locator_payload(corrupt)
    assert ok is True and ver == 1
    assert decoded is not None and decoded.locator_hex == payload.locator_hex

    # Flip 6 bits -> BCH_5 fails closed
    too_corrupt = corrupt.copy()
    too_corrupt[83] = 1.0 - too_corrupt[83]
    decoded_bad, ok_bad, _ = decode_locator_payload(too_corrupt)
    assert ok_bad is False and decoded_bad is None

    # Reserved namespace 0 and unsupported version rejected
    with pytest.raises(ValueError, match="namespace"):
        encode_locator_payload(protocol_version=1, namespace_id=0, locator_hex="abcdef012345")
    with pytest.raises(ValueError, match="protocol_version"):
        encode_locator_payload(protocol_version=2, namespace_id=1, locator_hex="abcdef012345")


def test_classical_dct_qim_roundtrip_and_bounds():
    backend = ClassicalDctQimBackend(delta=28.0)
    payload = encode_locator_payload(1, 3, "deadbeef1234")
    img = _textured_image(256, 256, seed=9)
    wm = backend.encode(img, payload)
    res = backend.decode(wm)
    assert res.detected is True
    assert res.payload is not None
    assert res.payload.locator_hex == "deadbeef1234"
    assert res.ber == 0.0

    # Undersized <64x64 image rejected explicitly
    with pytest.raises(ValueError, match="minimum"):
        backend.encode(_textured_image(32, 32, seed=1), payload)


def test_real_trustmark_onnx_offline_encode_decode_and_tamper_lock_rejection(tmp_path: Path):
    if not (REPO_ROOT / "models" / "trustmark" / "encoder_Q.onnx").exists():
        pytest.skip("optional external TrustMark ONNX artifacts not present in CI")
    backend = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)
    assert backend.encoder_sha256.startswith("sha256:")
    assert backend.decoder_sha256.startswith("sha256:")

    payload = generate_random_locator_payload(namespace_id=5, ecc_schema_id=1)
    cover = _textured_image(320, 240, seed=101)
    stego = backend.encode(cover, payload)
    assert stego.size == cover.size

    dec = backend.decode(stego)
    assert dec.detected is True
    assert dec.payload is not None
    assert dec.payload.locator_hex == payload.locator_hex

    # Negative control unwatermarked cover -> not detected
    neg = backend.decode(cover)
    assert neg.detected is False

    # Model lockfile SHA-256 mismatch MUST refuse initialization
    bad_lock = json.loads((REPO_ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    bad_lock["artifacts"][0]["sha256"] = "sha256:" + "0" * 64
    bad_lock_path = tmp_path / "bad-lock.json"
    bad_lock_path.write_text(json.dumps(bad_lock), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        OfflineTrustMarkOnnxBackend.from_lockfile(bad_lock_path, repo_root=REPO_ROOT)


def test_offline_registry_anti_overwrite_ambiguity_and_traversal_guards(tmp_path: Path):
    reg_dir = tmp_path / "registry"
    reg = OfflineProvenanceRegistry(reg_dir)
    payload = encode_locator_payload(1, 2, "112233445566")
    manifest_file = reg_dir / "manifests" / "m1.c2pa"
    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_file.write_bytes(b"dummy-c2pa-bytes")

    reg.register_record(
        payload=payload,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q-onnx",
        watermark_model_sha256="sha256:" + "a" * 64,
        reference_asset_sha256="sha256:" + "1" * 64,
        manifest_relpath="manifests/m1.c2pa",
        creator_opt_in=True,
    )
    # Path traversal rejected
    with pytest.raises(ValueError, match="traversal|outside"):
        reg.register_record(
            payload=payload,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="trustmark-Q-onnx",
            watermark_model_sha256="sha256:" + "a" * 64,
            reference_asset_sha256="sha256:" + "2" * 64,
            manifest_relpath="../escape.c2pa",
            creator_opt_in=True,
        )
    # Silent overwrite on mismatching reference_asset_sha256 fails closed by default
    with pytest.raises(ValueError, match="collision|overwrite"):
        reg.register_record(
            payload=payload,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version="trustmark-Q-onnx",
            watermark_model_sha256="sha256:" + "a" * 64,
            reference_asset_sha256="sha256:" + "2" * 64,
            manifest_relpath="manifests/m1.c2pa",
            creator_opt_in=True,
        )
    # Ambiguous resolution surfaces IDENTIFIER_AMBIGUOUS
    reg.register_record(
        payload=payload,
        watermark_algorithm="com.adobe.trustmark.Q",
        watermark_model_version="trustmark-Q-onnx",
        watermark_model_sha256="sha256:" + "a" * 64,
        reference_asset_sha256="sha256:" + "2" * 64,
        manifest_relpath="manifests/m1.c2pa",
        creator_opt_in=True,
        allow_ambiguity_append=True,
    )
    res = reg.lookup(payload)
    assert res.resolution_status == "IDENTIFIER_AMBIGUOUS"
    assert len(res.records) == 2

    # Missing locator -> IDENTIFIER_UNRESOLVED
    missing = encode_locator_payload(1, 2, "ffffffffffff")
    assert reg.lookup(missing).resolution_status == "IDENTIFIER_UNRESOLVED"
