"""Hybrid Creator Signing Pipeline Experiment (`M04-T08` + `M04-T09`).

Executes and independently verifies:
1. Watermark-only
2. C2PA-only
3. Spatial-only commitment
4. Combined Watermark + C2PA (`c2pa.soft-binding` com.adobe.trustmark.Q)
5. Combined Watermark + C2PA + Spatial Merkle commitment (13-step non-circular pipeline)
Plus stripped/recompressed offline provenance recovery through OfflineProvenanceRegistry.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import sys

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.spatial import build_commitment, canonicalize_image_bytes, verify_spatial_proof
from cryptolens_ref.watermark import (
    OfflineProvenanceRegistry,
    OfflineTrustMarkOnnxBackend,
    generate_random_locator_payload,
)

EXP_DIR = Path(__file__).resolve().parent
RUST_BIN = REPO_ROOT / "target" / "release" / "cryptolens-fixtures.exe"


def _sha256(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _ephemeral_es256_signer():
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M04 Research CA *.test")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    lk = ec.generate_private_key(ec.SECP256R1())
    ln = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "creator.watermark.cryptolens.test")])
    lc = (
        x509.CertificateBuilder()
        .subject_name(ln).issuer_name(ca_name)
        .public_key(lk.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = lc.public_bytes(serialization.Encoding.PEM) + ca_pem
    key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return ca_pem.decode("utf-8"), chain_pem, key_pem


def _sign_bytes_c2pa(src_bytes: bytes, manifest_def: dict, chain_pem: bytes, key_pem: bytes) -> bytes:
    signer_info = c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, chain_pem, key_pem, None)
    settings = c2pa.Settings.from_dict({"version": 1, "verify": {"verify_after_sign": False, "ocsp_fetch": False, "remote_manifest_fetch": False}})
    ctx = c2pa.Context(settings)
    with c2pa.Signer.from_info(signer_info) as signer:
        with c2pa.Builder(manifest_def, context=ctx) as builder:
            out_buf = io.BytesIO()
            builder.sign(signer, "image/png", io.BytesIO(src_bytes), out_buf)
            return out_buf.getvalue()


def _verify_c2pa(asset_bytes: bytes, ca_pem: str) -> tuple[bool, list[str]]:
    ctx = c2pa.Context(c2pa.Settings.from_dict({
        "version": 1,
        "verify": {"verify_after_reading": True, "verify_trust": True, "ocsp_fetch": False, "remote_manifest_fetch": False},
        "trust": {"user_anchors": ca_pem, "trust_config": "1.3.6.1.5.5.7.3.4"},
    }))
    with c2pa.Reader("image/png", io.BytesIO(asset_bytes), context=ctx) as reader:
        store = json.loads(reader.json())
    failures = [f.get("code", "") for f in store.get("validation_results", {}).get("activeManifest", {}).get("failure", [])]
    return len(failures) == 0, failures


def _rich_source_image(w: int = 256, h: int = 256, seed: int = 123) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    arr = np.zeros((h, w, 3), dtype=np.float32)
    arr[:, :, 0] = 110 + 65 * np.sin(xx / 16.0) + rng.normal(0, 8, (h, w))
    arr[:, :, 1] = 120 + 55 * np.cos(yy / 14.0) + rng.normal(0, 8, (h, w))
    arr[:, :, 2] = 105 + 45 * np.sin((xx - yy) / 20.0) + rng.normal(0, 8, (h, w))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def main() -> int:
    backend = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)
    ca_pem, chain_pem, key_pem = _ephemeral_es256_signer()

    src_img = _rich_source_image(256, 256, seed=2026)
    src_buf = io.BytesIO()
    src_img.save(src_buf, format="PNG")
    src_png_bytes = src_buf.getvalue()

    # Step 3-6: Watermark embed + verify
    payload = generate_random_locator_payload(namespace_id=1, ecc_schema_id=1)
    wm_img = backend.encode(src_img, payload, strength=1.0, creator_opt_in=True)
    wm_buf = io.BytesIO()
    wm_img.save(wm_buf, format="PNG")
    wm_png_bytes = wm_buf.getvalue()
    pre_sign_dec = backend.decode(Image.open(io.BytesIO(wm_png_bytes)))
    assert pre_sign_dec.detected and pre_sign_dec.payload == payload

    # Step 7: Spatial commitment from finalized watermarked pixels BEFORE signing
    wm_canon = canonicalize_image_bytes(wm_png_bytes, "png")
    ref_id = _sha256(wm_canon.pixels)
    spatial_comm, spatial_leaves = build_commitment(wm_canon, ref_id, 64, 64)
    full_spatial_bundle = {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": spatial_comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": spatial_leaves,
    }
    bundle_digest = _sha256(json.dumps(full_spatial_bundle, sort_keys=True, separators=(",", ":")).encode("utf-8"))

    # Five test modes requested by M04-T09
    modes_summary = {}

    # 1. Watermark-only
    modes_summary["watermark_only"] = {
        "detected": pre_sign_dec.detected,
        "locator_hex": pre_sign_dec.payload.locator_hex,
        "c2pa_present": False,
        "spatial_commitment_present": False,
    }

    # 2. C2PA-only
    dst_uri = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"
    m_c2pa_only = {
        "claim_generator_info": [{"name": "CRYPTOLENS_M04_Signing", "version": "0.4.0"}],
        "assertions": [{"label": "c2pa.actions.v2", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": dst_uri}]}}],
    }
    c2pa_only_bytes = _sign_bytes_c2pa(src_png_bytes, m_c2pa_only, chain_pem, key_pem)
    c2pa_ok, c2pa_fail = _verify_c2pa(c2pa_only_bytes, ca_pem)
    modes_summary["c2pa_only"] = {"c2pa_trusted": c2pa_ok, "failures": c2pa_fail}

    # 3. Spatial-only
    src_canon = canonicalize_image_bytes(src_png_bytes, "png")
    src_comm, src_leaves = build_commitment(src_canon, _sha256(src_canon.pixels), 64, 64)
    sp_only_res = verify_spatial_proof(src_canon, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": src_comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": src_leaves,
    })
    modes_summary["spatial_only"] = {"matching_tiles": sp_only_res["matching_tile_count"], "total_tiles": sp_only_res["total_tiles"]}

    # 4. Combined Watermark + C2PA soft binding
    m_wm_c2pa = {
        "claim_generator_info": [{"name": "CRYPTOLENS_M04_Signing", "version": "0.4.0"}],
        "assertions": [
            {"label": "c2pa.actions.v2", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": dst_uri}, {"action": "c2pa.watermarked"}]}},
            {"label": "c2pa.soft-binding", "data": {"alg": "com.adobe.trustmark.Q", "blocks": [{"scope": {}, "value": payload.c2pa_soft_binding_value}]}},
        ],
    }
    wm_c2pa_bytes = _sign_bytes_c2pa(wm_png_bytes, m_wm_c2pa, chain_pem, key_pem)
    wc_ok, wc_fail = _verify_c2pa(wm_c2pa_bytes, ca_pem)
    wc_dec = backend.decode(Image.open(io.BytesIO(wm_c2pa_bytes)))
    modes_summary["watermark_plus_c2pa"] = {
        "c2pa_trusted": wc_ok,
        "failures": wc_fail,
        "watermark_preserved": wc_dec.detected and wc_dec.payload == payload,
    }

    # 5. Full Hybrid: Watermark + C2PA soft-binding + Spatial Merkle Commitment (Steps 8-13)
    m_hybrid = {
        "claim_generator_info": [{"name": "CRYPTOLENS_M04_Signing", "version": "0.4.0"}],
        "assertions": [
            {"label": "c2pa.actions.v2", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": dst_uri}, {"action": "c2pa.watermarked"}]}},
            {"label": "c2pa.soft-binding", "data": {"alg": "com.adobe.trustmark.Q", "blocks": [{"scope": {}, "value": payload.c2pa_soft_binding_value}]}},
            {"label": "org.cryptolens.spatial.commitment.v1", "data": {"commitment": spatial_comm, "proof_bundle_digest_sha256": bundle_digest}},
        ],
    }
    hybrid_bytes = _sign_bytes_c2pa(wm_png_bytes, m_hybrid, chain_pem, key_pem)
    hy_c2pa_ok, hy_fail = _verify_c2pa(hybrid_bytes, ca_pem)
    hy_dec = backend.decode(Image.open(io.BytesIO(hybrid_bytes)))
    hy_canon = canonicalize_image_bytes(hybrid_bytes, "png")
    hy_sp = verify_spatial_proof(hy_canon, full_spatial_bundle)
    assert hy_c2pa_ok
    assert hy_dec.detected and hy_dec.payload == payload
    assert hy_sp["matching_tile_count"] == hy_sp["total_tiles"] == 16

    # Also cross-check Rust CLI spatial-verify-c2pa on hybrid_bytes
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        hy_path = tdp / "hybrid.png"
        ca_path = tdp / "ca.crt"
        sp_path = tdp / "hybrid.proof.json"
        hy_path.write_bytes(hybrid_bytes)
        ca_path.write_text(ca_pem, encoding="utf-8")
        sp_path.write_text(json.dumps(full_spatial_bundle), encoding="utf-8")
        epoch_now = str(int(dt.datetime.now(dt.timezone.utc).timestamp()))
        rust_out = json.loads(subprocess.run(
            [
                str(RUST_BIN), "spatial-verify-c2pa",
                "--candidate", str(hy_path),
                "--reference", str(hy_path),
                "--proof", str(sp_path),
                "--anchors", str(ca_path),
                "--research-profile",
                "--now-epoch", epoch_now,
                "--issued-epoch", epoch_now,
            ],
            capture_output=True, text=True, check=True,
        ).stdout)

        # Step 13 + M04-T08 Offline Provenance Recovery after stripping metadata + JPEG Q90 recompression
        reg = OfflineProvenanceRegistry(tdp / "reg")
        mf_rel = "manifests/hybrid_ref.png"
        (tdp / "reg" / mf_rel).parent.mkdir(parents=True, exist_ok=True)
        (tdp / "reg" / mf_rel).write_bytes(hybrid_bytes)
        rec = reg.register_record(
            payload=payload,
            watermark_algorithm="com.adobe.trustmark.Q",
            watermark_model_version=backend.model_version,
            watermark_model_sha256=backend.decoder_sha256,
            reference_asset_sha256=_sha256(hybrid_bytes),
            manifest_relpath=mf_rel,
            spatial_commitment_root=spatial_comm["merkle_root"],
            creator_opt_in=True,
        )

        # Strip C2PA metadata + re-encode JPEG Q90 -> provenance recovery
        stripped_buf = io.BytesIO()
        Image.open(io.BytesIO(hybrid_bytes)).convert("RGB").save(stripped_buf, format="JPEG", quality=90)
        stripped_bytes = stripped_buf.getvalue()
        rec_dec = backend.decode(Image.open(io.BytesIO(stripped_bytes)))
        lookup = reg.lookup(rec_dec.payload) if rec_dec.payload else None
        recovered = reg.verify_recovered_record(
            lookup.records[0], candidate_asset_sha256=_sha256(stripped_bytes), trust_anchors_pem=ca_pem
        ) if lookup and lookup.records else None

    modes_summary["full_hybrid_wm_c2pa_spatial"] = {
        "c2pa_trusted": hy_c2pa_ok,
        "watermark_preserved_after_signing": hy_dec.detected and hy_dec.payload == payload,
        "spatial_all_tiles_intact": hy_sp["matching_tile_count"] == 16,
        "rust_cli_combined_summary": rust_out["combined_report"]["primary_summary"],
        "rust_cli_spatial_axis": rust_out["combined_report"]["axes"]["spatial_proof"],
    }
    recovery_summary = {
        "stripped_jpeg_q90_watermark_recovered": bool(rec_dec.detected and rec_dec.payload == payload),
        "registry_resolution_status": lookup.resolution_status if lookup else None,
        "recovered_provenance_status": recovered.recovery_status if recovered else None,
        "recovered_reference_sig_valid": recovered.reference_sig_valid if recovered else False,
        "candidate_matches_reference_bytes": recovered.candidate_matches_reference_bytes if recovered else None,
    }

    report = {
        "schema_version": "1.0.0",
        "locator_hex": payload.locator_hex,
        "modes": modes_summary,
        "offline_recovery_after_strip_jpeg_q90": recovery_summary,
        "private_keys_persisted": 0,
    }
    (EXP_DIR / "hybrid_signing_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
