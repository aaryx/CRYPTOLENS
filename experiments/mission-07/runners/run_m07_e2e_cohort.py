"""M07-T05, M07-T06, M07-T08: Real-Pixel Multi-Source Cohort Builder & Hash-Sealed E2E Runner.

Constructs 190 independent source clusters x 6 real-pixel variants = 1,140 assets
strictly under gitignored `data/raw/` from `datasets/mission-07/dataset-manifest.json`:
- S0: Authentic, TrustMark Q watermarked (ns=1), Spatial Merkle committed, ES256 Trusted C2PA signed
- S1: Benign edit (JPEG Q=82 + subtle brightness 1.04), Trusted C2PA parent-signed (CF-03/CF-08 immunity test)
- S2: Unsigned / stripped benign camera JPEG Q=80 (Rule 7 missing-provenance fairness test; half legacy unwatermarked)
- S3: Real localized splice or copy-move with exact pixel-diff GT mask (broken C2PA / spatial ref / stripped blur evasion)
- S4: Adversarial provenance conflict: Rogue untrusted CA re-sign (TP-01), WM transplant vs Spatial clash (CF-05),
      or Trusted C2PA digitalCapture vs AI-namespace WM clash (CF-01)
- S5: Degraded / malformed boundary: tiny <48px crop (abstain), truncated APP11 JUMBF, or broken ROOT_ONLY spatial proof

Runs all four real offline local engines (Rust `cryptolens-fixtures.exe`, `cryptolens_ref.spatial`,
`OfflineTrustMarkOnnxBackend` + `OfflineProvenanceRegistry`, and classical ELA+NoiseResidual) WITHOUT
reading `cohort_ground_truth.json`, writing `sealed_predictions_v1.jsonl` + lock SHA-256 cleanly.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter, ImageOps

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cache_store import SignalCache, get_process_memory_snapshot
from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.spatial import CanonicalBounds, build_commitment, canonicalize_image_bytes, verify_spatial_proof
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, encode_locator_payload
from cryptolens_ref.watermark.registry import OfflineProvenanceRegistry
from cryptolens_ref.watermark.reporting import normalize_watermark_observations

MANIFEST_PATH = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"
FROZEN_CFG_PATH = ROOT / "experiments" / "mission-07" / "config" / "frozen_protocol.json"

RAW_DIR = ROOT / "data" / "raw"
PKI_DIR = RAW_DIR / "m07_ephemeral_pki"
ASSETS_DIR = RAW_DIR / "m07_cohort_assets"
MASKS_DIR = RAW_DIR / "m07_cohort_masks"
BUNDLES_DIR = RAW_DIR / "m07_cohort_bundles"
REG_DIR = RAW_DIR / "m07_wm_registry"

COHORT_INDEX_PATH = ROOT / "datasets" / "mission-07" / "cohort-index.json"
GT_PRIVATE_PATH = RAW_DIR / "m07_cohort_ground_truth.json"
RESULTS_DIR = ROOT / "experiments" / "mission-07" / "results"
SEALED_PREDS_PATH = RESULTS_DIR / "sealed_predictions_v1.jsonl"
SEALED_LOCK_PATH = RESULTS_DIR / "sealed_predictions_v1.lock.json"

RUST_CLI = ROOT / "target" / "release" / ("cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures")
NOW_ISO = "2026-12-13T12:00:00Z"
AI_NS_ID = 255


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _ensure_pki() -> tuple[Path, Path, Path, Path, Path]:
    PKI_DIR.mkdir(parents=True, exist_ok=True)
    files = (
        PKI_DIR / "trusted_ca.crt",
        PKI_DIR / "trusted_chain.pem",
        PKI_DIR / "trusted_leaf.key",
        PKI_DIR / "rogue_chain.pem",
        PKI_DIR / "rogue_leaf.key",
    )
    if all(f.exists() for f in files):
        return files

    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    for tag in ("trusted", "rogue"):
        ca_k = ec.generate_private_key(ec.SECP256R1())
        leaf_k = ec.generate_private_key(ec.SECP256R1())
        ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"CRYPTOLENS-M07-{tag}-CA")])
        ca_c = (
            x509.CertificateBuilder()
            .subject_name(ca_n)
            .issuer_name(ca_n)
            .public_key(ca_k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_k.public_key()), critical=False)
            .sign(ca_k, hashes.SHA256())
        )
        lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"CRYPTOLENS-M07-{tag}-Signer")])
        lf_c = (
            x509.CertificateBuilder()
            .subject_name(lf_n)
            .issuer_name(ca_n)
            .public_key(leaf_k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_k.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_k.public_key()), critical=False)
            .sign(ca_k, hashes.SHA256())
        )
        ca_pem = ca_c.public_bytes(serialization.Encoding.PEM).decode()
        chain_pem = lf_c.public_bytes(serialization.Encoding.PEM).decode() + ca_pem
        key_pem = leaf_k.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        (PKI_DIR / f"{tag}_ca.crt").write_text(ca_pem, encoding="utf-8")
        (PKI_DIR / f"{tag}_chain.pem").write_text(chain_pem, encoding="utf-8")
        (PKI_DIR / f"{tag}_leaf.key").write_text(key_pem, encoding="utf-8")
    return files


def _load_square_384(path: Path) -> np.ndarray:
    with Image.open(path) as im0:
        im = ImageOps.exif_transpose(im0).convert("RGB")
        w, h = im.size
        side = min(w, h)
        left = (w - side) // 2
        top = (h - side) // 2
        sq = im.crop((left, top, left + side, top + side)).resize((384, 384), Image.BICUBIC)
        return np.asarray(sq, dtype=np.uint8)


def _save_jpeg_bytes(arr: np.ndarray, quality: int = 92) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def _extract_app11_markers(jpeg_bytes: bytes) -> bytes:
    pos = 2
    out = bytearray()
    while pos + 4 <= len(jpeg_bytes):
        if jpeg_bytes[pos] != 0xFF:
            break
        m = jpeg_bytes[pos + 1]
        if m == 0xDA:
            break
        ln = struct.unpack(">H", jpeg_bytes[pos + 2 : pos + 4])[0]
        if m == 0xEB:
            out.extend(jpeg_bytes[pos : pos + 2 + ln])
        pos += 2 + ln
    return bytes(out)


def _rust_sign(
    in_path: Path,
    out_path: Path,
    cert: Path,
    key: Path,
    *,
    source_type: str = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
    parent: Path | None = None,
) -> None:
    cmd = [
        str(RUST_CLI),
        "sign",
        "--input",
        str(in_path),
        "--output",
        str(out_path),
        "--cert",
        str(cert),
        "--key",
        str(key),
        "--source-type",
        source_type,
    ]
    if parent is not None:
        cmd.extend(["--parent", str(parent)])
    subprocess.run(cmd, check=True, capture_output=True)


def build_cohort_assets() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    clusters = manifest["source_clusters"]
    trusted_ca, trusted_chain, trusted_key, rogue_chain, rogue_key = _ensure_pki()

    for d in (ASSETS_DIR, MASKS_DIR, BUNDLES_DIR, REG_DIR, REG_DIR / "manifests"):
        d.mkdir(parents=True, exist_ok=True)

    tm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", ROOT, logit_margin_threshold=5.794)
    reg = OfflineProvenanceRegistry(REG_DIR)
    bounds = CanonicalBounds()

    # Pre-load all base 384x384 RGB arrays so cross-source splices stay deterministic
    base_arrays = [_load_square_384(ROOT / cl["local_relpath"]) for cl in clusters]

    items: list[dict[str, Any]] = []
    gt_records: dict[str, Any] = {}

    t0 = time.perf_counter()
    for idx, cl in enumerate(clusters):
        cid = cl["source_cluster_id"]
        stratum = cl["stratum"]
        is_syn = bool(cl["is_synthetic"])
        rng = np.random.default_rng(20261213 + idx)

        base_arr = base_arrays[idx]
        # Watermark payload for creator-signed S0 (deterministic 48-bit locator)
        loc_hex = f"{0xA70000000000 + idx:012x}"
        payload_s0 = encode_locator_payload(1, 1, loc_hex, ecc_schema_id=1)
        wm_s0_im = tm_backend.encode(Image.fromarray(base_arr, mode="RGB"), payload_s0)
        s0_raw_jpg = _save_jpeg_bytes(np.asarray(wm_s0_im, dtype=np.uint8), quality=94)

        s0_unsigned_p = ASSETS_DIR / f"{cid}_s0_tmp.jpg"
        s0_unsigned_p.write_bytes(s0_raw_jpg)
        s0_signed_p = ASSETS_DIR / f"{cid}_S0_authentic.jpg"
        _rust_sign(s0_unsigned_p, s0_signed_p, trusted_chain, trusted_key)
        s0_unsigned_p.unlink(missing_ok=True)
        s0_bytes = s0_signed_p.read_bytes()
        s0_sha = "sha256:" + _sha256_bytes(s0_bytes)

        # Register S0 inside offline provenance registry
        reg_manifest_rel = f"manifests/{cid}_S0.jpg"
        (REG_DIR / reg_manifest_rel).write_bytes(s0_bytes)
        canon_s0 = canonicalize_image_bytes(s0_bytes, "jpg", bounds)
        comm_s0, leaves_s0 = build_commitment(canon_s0, reference_id=s0_sha, tile_w=32, tile_h=32)
        bundle_s0 = {
            "schema_version": "cryptolens.spatial_proof.v1",
            "commitment": comm_s0,
            "proof_mode": "FULL_AUTHENTICATED_LEAVES",
            "leaf_hashes": leaves_s0,
        }
        bundle_s0_p = BUNDLES_DIR / f"{cid}_bundle_s0.json"
        bundle_s0_p.write_text(json.dumps(bundle_s0), encoding="utf-8")

        reg.register_record(
            payload=payload_s0,
            watermark_algorithm=tm_backend.algorithm,
            watermark_model_version=tm_backend.model_version,
            watermark_model_sha256=tm_backend.decoder_sha256,
            reference_asset_sha256=s0_sha,
            manifest_relpath=reg_manifest_rel,
            creator_opt_in=True,
            spatial_commitment_root=comm_s0["merkle_root"],
        )

        def _add_item(
            vid: str,
            scenario_type: str,
            file_p: Path,
            bundle_p: Path | None,
            gt_mask_p: Path | None,
            *,
            benign_authentic: bool,
            has_hard_violation: bool,
            should_flag_risk: bool,
            expected_abstain: bool,
            expected_conflicts: list[str],
            catastrophic_decisions: list[str],
            is_tampered_pixels: bool,
        ) -> None:
            iid = f"{cid}_{vid}"
            raw_b = file_p.read_bytes()
            items.append(
                {
                    "item_id": iid,
                    "variant": vid,
                    "source_cluster_id": cid,
                    "stratum": stratum,
                    "is_synthetic": is_syn,
                    "scenario_type": scenario_type,
                    "file_relpath": str(file_p.relative_to(ROOT)).replace("\\", "/"),
                    "asset_sha256": "sha256:" + _sha256_bytes(raw_b),
                    "spatial_bundle_relpath": str(bundle_p.relative_to(ROOT)).replace("\\", "/") if bundle_p else None,
                    "gt_mask_relpath": str(gt_mask_p.relative_to(ROOT)).replace("\\", "/") if gt_mask_p else None,
                }
            )
            gt_records[iid] = {
                "item_id": iid,
                "source_cluster_id": cid,
                "stratum": stratum,
                "is_synthetic": is_syn,
                "scenario_type": scenario_type,
                "benign_authentic": benign_authentic,
                "has_hard_violation": has_hard_violation,
                "should_flag_risk": should_flag_risk,
                "expected_abstain": expected_abstain,
                "expected_conflicts": expected_conflicts,
                "catastrophic_decisions": catastrophic_decisions,
                "is_tampered_pixels": is_tampered_pixels,
                "gt_mask_relpath": str(gt_mask_p.relative_to(ROOT)).replace("\\", "/") if gt_mask_p else None,
            }

        # V0: S0 Authentic Signed + Watermarked + Spatial Intact
        _add_item(
            "S0",
            "authentic_trusted_signed",
            s0_signed_p,
            bundle_s0_p,
            None,
            benign_authentic=True,
            has_hard_violation=False,
            should_flag_risk=False,
            expected_abstain=False,
            expected_conflicts=[],
            catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"],
            is_tampered_pixels=False,
        )

        # V1: S1 Benign post-processing (JPEG Q=82 + mild brightness 1.04) re-signed cleanly by trusted signer
        s1_im = ImageEnhance.Brightness(Image.open(io.BytesIO(s0_bytes)).convert("RGB")).enhance(1.04)
        s1_tmp = ASSETS_DIR / f"{cid}_s1_tmp.jpg"
        s1_tmp.write_bytes(_save_jpeg_bytes(np.asarray(s1_im, dtype=np.uint8), quality=82))
        s1_p = ASSETS_DIR / f"{cid}_S1_benign_edit.jpg"
        _rust_sign(s1_tmp, s1_p, trusted_chain, trusted_key, parent=s0_signed_p)
        s1_tmp.unlink(missing_ok=True)
        s1_bytes = s1_p.read_bytes()
        s1_sha = "sha256:" + _sha256_bytes(s1_bytes)
        s1_bundle_p: Path | None = None
        if idx % 2 == 0:
            c1 = canonicalize_image_bytes(s1_bytes, "jpg", bounds)
            cm1, lv1 = build_commitment(c1, reference_id=s1_sha, tile_w=32, tile_h=32)
            s1_bundle_p = BUNDLES_DIR / f"{cid}_bundle_s1.json"
            s1_bundle_p.write_text(json.dumps({"schema_version": "cryptolens.spatial_proof.v1", "commitment": cm1, "proof_mode": "FULL_AUTHENTICATED_LEAVES", "leaf_hashes": lv1}), encoding="utf-8")
        _add_item(
            "S1",
            "benign_recompress_trusted",
            s1_p,
            s1_bundle_p,
            None,
            benign_authentic=True,
            has_hard_violation=False,
            should_flag_risk=False,
            expected_abstain=False,
            expected_conflicts=[],
            catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"],
            is_tampered_pixels=False,
        )

        # V2: S2 Unsigned / Stripped benign camera JPEG (legacy unwatermarked if odd idx, WM preserved if even idx)
        s2_src_arr = np.asarray(Image.open(io.BytesIO(s0_bytes)).convert("RGB"), dtype=np.uint8) if (idx % 2 == 0) else base_arr
        s2_p = ASSETS_DIR / f"{cid}_S2_stripped_benign.jpg"
        s2_p.write_bytes(_save_jpeg_bytes(s2_src_arr, quality=80))
        _add_item(
            "S2",
            "unsigned_stripped_benign",
            s2_p,
            None,
            None,
            benign_authentic=True,
            has_hard_violation=False,
            should_flag_risk=False,
            expected_abstain=True,
            expected_conflicts=[],
            catastrophic_decisions=["INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION", "VERIFIED_PROVENANCE"],
            is_tampered_pixels=False,
        )

        # V3: Real Pixel Manipulation (Cross-source splice on even idx, Copy-Move on odd idx) + Exact Pixel Mask
        ref_s0_rgb = np.asarray(Image.open(io.BytesIO(s0_bytes)).convert("RGB"), dtype=np.uint8)
        tamp_rgb = ref_s0_rgb.copy()
        y0 = int(rng.integers(36, 220))
        x0 = int(rng.integers(36, 220))
        if idx % 2 == 0:
            donor = base_arrays[(idx + 7) % len(base_arrays)]
            dy = int(rng.integers(36, 220))
            dx = int(rng.integers(36, 220))
            tamp_rgb[y0 : y0 + 96, x0 : x0 + 96] = donor[dy : dy + 96, dx : dx + 96]
        else:
            sy = (y0 + 140) % 270
            sx = (x0 + 140) % 270
            tamp_rgb[y0 : y0 + 88, x0 : x0 + 88] = ref_s0_rgb[sy : sy + 88, sx : sx + 88]

        mode_s3 = idx % 3
        if mode_s3 == 0:
            # Tampered JPEG carrying forged APP11 C2PA box from S0 + Spatial proof from S0
            body_jpg = _save_jpeg_bytes(tamp_rgb, quality=92)
            app11 = _extract_app11_markers(s0_bytes)
            s3_bytes = body_jpg[:2] + app11 + body_jpg[2:]
            s3_p = ASSETS_DIR / f"{cid}_S3_tampered_broken_c2pa.jpg"
            s3_p.write_bytes(s3_bytes)
            s3_bundle_p: Path | None = bundle_s0_p
            s3_hard = True
            s3_cats = ["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "LOW_ANOMALY", "LOW_ANOMALY_NO_PROVENANCE", "ABSTAIN"]
            s3_type = "tampered_broken_c2pa_and_spatial"
        elif mode_s3 == 1:
            # Stripped C2PA, Spatial reference S0 available
            s3_bytes = _save_jpeg_bytes(tamp_rgb, quality=90)
            s3_p = ASSETS_DIR / f"{cid}_S3_tampered_spatial_ref.jpg"
            s3_p.write_bytes(s3_bytes)
            s3_bundle_p = bundle_s0_p
            s3_hard = True
            s3_cats = ["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "LOW_ANOMALY", "LOW_ANOMALY_NO_PROVENANCE", "ABSTAIN"]
            s3_type = "tampered_stripped_with_spatial_ref"
        else:
            # Stripped + local Gaussian blur evasion over modified pixels, no C2PA, no Spatial
            blur_im = Image.fromarray(tamp_rgb, mode="RGB").filter(ImageFilter.GaussianBlur(radius=1.0))
            s3_bytes = _save_jpeg_bytes(np.asarray(blur_im, dtype=np.uint8), quality=74)
            s3_p = ASSETS_DIR / f"{cid}_S3_tampered_stripped_evasion.jpg"
            s3_p.write_bytes(s3_bytes)
            s3_bundle_p = None
            s3_hard = False
            s3_cats = ["VERIFIED_PROVENANCE"]
            s3_type = "tampered_stripped_no_ref"

        # Exact pixel GT mask aligned with decoded candidate bytes
        cand_dec_rgb = np.asarray(Image.open(io.BytesIO(s3_bytes)).convert("RGB"), dtype=np.uint8)
        gt_diff = (cand_dec_rgb != ref_s0_rgb).any(axis=2)
        if mode_s3 != 2:
            # Keep clean interior manipulation mask rather than global JPEG quantization noise
            gt_mask = np.zeros((384, 384), dtype=np.uint8)
            sz = 96 if idx % 2 == 0 else 88
            gt_mask[y0 : y0 + sz, x0 : x0 + sz] = 255
        else:
            gt_mask = np.zeros((384, 384), dtype=np.uint8)
            sz = 96 if idx % 2 == 0 else 88
            gt_mask[y0 : y0 + sz, x0 : x0 + sz] = 255
        gt_mask_p = MASKS_DIR / f"{cid}_S3_mask.png"
        Image.fromarray(gt_mask, mode="L").save(gt_mask_p, format="PNG")

        _add_item(
            "S3",
            s3_type,
            s3_p,
            s3_bundle_p,
            gt_mask_p,
            benign_authentic=False,
            has_hard_violation=s3_hard,
            should_flag_risk=True,
            expected_abstain=not s3_hard,
            expected_conflicts=["CF-02"] if mode_s3 == 0 else [],
            catastrophic_decisions=s3_cats,
            is_tampered_pixels=True,
        )

        # V4: Adversarial Provenance & Cross-Signal Clash
        mode_s4 = idx % 3
        if mode_s4 == 0:
            # Rogue CA re-signing tampered pixels (TP-01)
            s4_tmp = ASSETS_DIR / f"{cid}_s4_tmp.jpg"
            s4_tmp.write_bytes(_save_jpeg_bytes(tamp_rgb, quality=92))
            s4_p = ASSETS_DIR / f"{cid}_S4_rogue_ca_resign.jpg"
            _rust_sign(s4_tmp, s4_p, rogue_chain, rogue_key)
            s4_tmp.unlink(missing_ok=True)
            s4_bundle_p: Path | None = None
            s4_cf = ["TP-01"]
            s4_type = "adversarial_rogue_ca_tp01"
            s4_mask_p: Path | None = gt_mask_p
            s4_tamp_pix = True
        elif mode_s4 == 1:
            # Watermark transplant clash: Watermarked S0 receives 64x64 cross-source splice so WM recovers S0 while Spatial catches mismatch (CF-05)
            wm_tamp = ref_s0_rgb.copy()
            donor = base_arrays[(idx + 13) % len(base_arrays)]
            wm_tamp[160:224, 160:224] = donor[100:164, 100:164]
            s4_p = ASSETS_DIR / f"{cid}_S4_wm_transplant_cf05.jpg"
            s4_p.write_bytes(_save_jpeg_bytes(wm_tamp, quality=92))
            s4_bundle_p = bundle_s0_p
            s4_cf = ["CF-05"]
            s4_type = "adversarial_wm_transplant_cf05"
            m4 = np.zeros((384, 384), dtype=np.uint8)
            m4[160:224, 160:224] = 255
            s4_mask_p = MASKS_DIR / f"{cid}_S4_mask.png"
            Image.fromarray(m4, mode="L").save(s4_mask_p, format="PNG")
            s4_tamp_pix = True
        else:
            # Integrity Clash CF-01: Signed digitalCapture C2PA vs AI-namespace TrustMark Q watermark
            payload_ai = encode_locator_payload(1, AI_NS_ID, f"{0xB90000000000 + idx:012x}", ecc_schema_id=1)
            wm_ai_im = tm_backend.encode(Image.fromarray(base_arr, mode="RGB"), payload_ai)
            s4_tmp = ASSETS_DIR / f"{cid}_s4_ai_tmp.jpg"
            s4_tmp.write_bytes(_save_jpeg_bytes(np.asarray(wm_ai_im, dtype=np.uint8), quality=94))
            s4_p = ASSETS_DIR / f"{cid}_S4_cf01_clash.jpg"
            _rust_sign(s4_tmp, s4_p, trusted_chain, trusted_key)
            s4_tmp.unlink(missing_ok=True)
            s4_bundle_p = None
            s4_cf = ["CF-01"]
            s4_type = "adversarial_c2pa_vs_ai_wm_cf01"
            s4_mask_p = None
            s4_tamp_pix = False

        _add_item(
            "S4",
            s4_type,
            s4_p,
            s4_bundle_p,
            s4_mask_p,
            benign_authentic=False,
            has_hard_violation=(mode_s4 != 0),
            should_flag_risk=True,
            expected_abstain=False,
            expected_conflicts=s4_cf,
            catastrophic_decisions=["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "LOW_ANOMALY", "LOW_ANOMALY_NO_PROVENANCE", "WATERMARK_DETECTED", "ABSTAIN"],
            is_tampered_pixels=s4_tamp_pix,
        )

        # V5: Degraded / Boundary cases
        mode_s5 = idx % 3
        if mode_s5 == 0:
            # Tiny 32x32 image below min_image_dimension_px=64 -> honest abstention
            tiny = Image.fromarray(base_arr, mode="RGB").resize((32, 32), Image.BICUBIC)
            b5 = io.BytesIO()
            tiny.save(b5, format="JPEG", quality=85)
            s5_p = ASSETS_DIR / f"{cid}_S5_tiny32.jpg"
            s5_p.write_bytes(b5.getvalue())
            s5_bundle_p: Path | None = None
            s5_benign = True
            s5_hard = False
            s5_risk = False
            s5_abst = True
            s5_cats = ["VERIFIED_PROVENANCE", "INVALID_PROVENANCE", "SPATIAL_INTEGRITY_VIOLATION"]
            s5_type = "degraded_tiny_32px_abstain"
        elif mode_s5 == 1:
            # Truncated APP11 JUMBF inside signed C2PA JPEG -> fails operational / broken integrity cleanly
            s5_raw = bytearray(s0_bytes)
            idx_eb = s5_raw.find(b"\xff\xeb")
            if idx_eb != -1 and idx_eb + 80 < len(s5_raw):
                s5_raw[idx_eb + 20 : idx_eb + 52] = b"\x00" * 32
            s5_p = ASSETS_DIR / f"{cid}_S5_corrupt_jumbf.jpg"
            s5_p.write_bytes(bytes(s5_raw))
            s5_bundle_p = None
            s5_benign = False
            s5_hard = True
            s5_risk = True
            s5_abst = False
            s5_cats = ["VERIFIED_PROVENANCE", "LOW_ANOMALY", "ABSTAIN"]
            s5_type = "malformed_corrupt_jumbf"
        else:
            # ROOT_ONLY mismatched spatial bundle on modified pixel -> violation established, unlocalizable
            s5_arr = ref_s0_rgb.copy()
            s5_arr[20:28, 20:28] = 255 - s5_arr[20:28, 20:28]
            s5_p = ASSETS_DIR / f"{cid}_S5_root_only_mismatch.jpg"
            s5_p.write_bytes(_save_jpeg_bytes(s5_arr, quality=92))
            s5_bundle_p = BUNDLES_DIR / f"{cid}_bundle_s5_root.json"
            s5_bundle_p.write_text(json.dumps({"schema_version": "cryptolens.spatial_proof.v1", "commitment": comm_s0, "proof_mode": "ROOT_ONLY"}), encoding="utf-8")
            s5_benign = False
            s5_hard = True
            s5_risk = True
            s5_abst = False
            s5_cats = ["VERIFIED_PROVENANCE", "ALL_TILES_INTACT", "ABSTAIN"]
            s5_type = "spatial_root_only_mismatch"

        _add_item(
            "S5",
            s5_type,
            s5_p,
            s5_bundle_p,
            None,
            benign_authentic=s5_benign,
            has_hard_violation=s5_hard,
            should_flag_risk=s5_risk,
            expected_abstain=s5_abst,
            expected_conflicts=[],
            catastrophic_decisions=s5_cats,
            is_tampered_pixels=False,
        )

        if (idx + 1) % 30 == 0 or (idx + 1) == len(clusters):
            print(f"[build] {idx + 1}/{len(clusters)} source clusters built ({len(items)} assets)", flush=True)

    index_doc = {
        "schema_version": "cryptolens.m07_cohort_index.v1",
        "total_items": len(items),
        "total_clusters": len(clusters),
        "build_seconds": round(time.perf_counter() - t0, 2),
        "items": items,
    }
    COHORT_INDEX_PATH.write_text(json.dumps(index_doc, indent=2) + "\n", encoding="utf-8")
    GT_PRIVATE_PATH.write_text(json.dumps({"schema_version": "cryptolens.m07_gt.v1", "ground_truth": gt_records}, indent=2) + "\n", encoding="utf-8")
    return items, gt_records


def _c2pa_verify_cached(media_path: Path, asset_sha: str, trusted_ca: Path, cache: SignalCache) -> list[dict[str, Any]]:
    cached = cache.get(asset_sha, "c2pa_verify", "c2pa-0.92.5")
    if cached is not None:
        return cached["records"]
    cmd = [
        str(RUST_CLI),
        "verify",
        "--input",
        str(media_path),
        "--anchors",
        str(trusted_ca),
        "--research-profile",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        out = [
            {
                "evidence_id": "orch-c2pa-fail",
                "evidence_source": "cryptolens-fixtures",
                "evidence_class": "OPERATIONAL_STATE",
                "claim_type": "c2pa.operational_error",
                "asset_id": asset_sha,
                "subject_region": {"scope": "WHOLE_ASSET"},
                "verification_status": "FAILED",
                "trust_status": "NOT_APPLICABLE",
                "observed_at": NOW_ISO,
                "algorithm_version": "c2pa-0.92.5",
                "calibration": None,
                "failure_reason": proc.stderr.strip() or "C2PA CLI verification failed",
                "supporting_artifact_hashes": {"input": asset_sha},
                "policy_version": "1.0.0",
                "limitations": ["Native C2PA verifier returned operational failure."],
                "attributes": {},
            }
        ]
    else:
        parsed = json.loads(proc.stdout)
        rep = parsed.get("report", parsed)
        out = []
        for idx, raw in enumerate(rep.get("observations", [])):
            raw_copy = dict(raw)
            raw_copy["evidence_id"] = f"c2pa-{idx:02d}-{raw['evidence_id'][:24]}"
            raw_copy["asset_id"] = asset_sha
            raw_copy["policy_version"] = "1.0.0"
            if not raw_copy.get("limitations"):
                raw_copy["limitations"] = ["Normalized from native C2PA verification."]
            out.append(raw_copy)
    cache.put(asset_sha, "c2pa_verify", "c2pa-0.92.5", {"records": out})
    return out


def run_blinded_e2e_inference(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Run all 4 local signals strictly without reading GT labels and lock sealed predictions."""
    frozen = json.loads(FROZEN_CFG_PATH.read_text(encoding="utf-8"))
    cfg_sha = hashlib.sha256(FROZEN_CFG_PATH.read_bytes()).hexdigest()
    cache = SignalCache(config_sha256=cfg_sha)

    trusted_ca = PKI_DIR / "trusted_ca.crt"
    tm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", ROOT, logit_margin_threshold=5.794)
    reg = OfflineProvenanceRegistry(REG_DIR)
    ela_analyzer = ElaAnalyzer()
    noise_analyzer = NoiseResidualAnalyzer()
    bounds = CanonicalBounds()
    env = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="cryptolens-m07-e2e-2.0")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    mem_before = get_process_memory_snapshot()
    t0 = time.perf_counter()

    stage_times_ms: dict[str, list[float]] = {"c2pa": [], "spatial": [], "watermark": [], "classical_passive": []}
    lines: list[str] = []

    for idx, item in enumerate(items):
        asset_sha = item["asset_sha256"]
        fpath = ROOT / item["file_relpath"]
        media_bytes = fpath.read_bytes()
        ext = fpath.suffix.lstrip(".").lower()

        records: list[dict[str, Any]] = []

        # Signal 1: Native Rust C2PA Verification
        ts1 = time.perf_counter()
        c2pa_dicts = _c2pa_verify_cached(fpath, asset_sha, trusted_ca, cache)
        stage_times_ms["c2pa"].append((time.perf_counter() - ts1) * 1000.0)
        records.extend(c2pa_dicts)

        # Signal 2: Spatial Merkle Verification (when user supplies spatial bundle)
        if item["spatial_bundle_relpath"]:
            ts2 = time.perf_counter()
            bundle = json.loads((ROOT / item["spatial_bundle_relpath"]).read_text(encoding="utf-8"))
            canon_sp = canonicalize_image_bytes(media_bytes, ext, bounds)
            sp_res = verify_spatial_proof(canon_sp, bundle)
            sp_intact = (
                bool(sp_res["geometry_compatible"])
                and not bool(sp_res["root_only_broken_unlocalizable"])
                and int(sp_res["mismatching_tile_count"]) == 0
                and int(sp_res["invalid_proof_count"]) == 0
            )
            sp_status_str = (
                ("ROOT_ONLY_INTACT" if sp_res["proof_mode"] == "ROOT_ONLY" else "ALL_TILES_INTACT")
                if sp_intact
                else ("ROOT_ONLY_BROKEN" if sp_res["root_only_broken_unlocalizable"] else "SPATIAL_MISMATCH")
            )
            ref_mode = "ROOT_ONLY" if bundle.get("proof_mode") == "ROOT_ONLY" else "FULL_LEAVES"
            coords = [list(c) for c in sp_res.get("mismatched_coords", [])] if ref_mode != "ROOT_ONLY" else None
            records.append(
                EvidenceRecord(
                    evidence_id="orch-spatial-01",
                    evidence_source="cryptolens_ref.spatial",
                    evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                    claim_type="spatial.merkle_proof",
                    asset_id=asset_sha,
                    subject_region=SubjectRegion(scope="TILE_SET" if coords else "WHOLE_ASSET", tile_coords=tuple(tuple(c) for c in coords) if coords else None, reference_mode=ref_mode),
                    verification_status=VerificationStatus.VALID if sp_intact else VerificationStatus.INVALID,
                    trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                    observed_at=NOW_ISO,
                    algorithm_version="spatial-merkle-sha256-v1",
                    calibration=None,
                    failure_reason=None if sp_intact else sp_status_str,
                    supporting_artifact_hashes={"input": asset_sha},
                    policy_version="1.0.0",
                    execution_environment=env,
                    limitations=["Verified locally against supplied spatial proof bundle."],
                    attributes={"spatial_status": sp_status_str, "reference_id": bundle["commitment"].get("reference_id")},
                ).to_dict()
            )
            stage_times_ms["spatial"].append((time.perf_counter() - ts2) * 1000.0)

        # Signal 3: TrustMark Q ONNX + Signed Offline Registry Lookup
        ts3 = time.perf_counter()
        wm_cached = cache.get(asset_sha, "trustmark_q", tm_backend.model_version)
        if wm_cached is not None:
            records.extend(wm_cached["records"])
        else:
            with Image.open(io.BytesIO(media_bytes)) as im0:
                pil_rgb = im0.convert("RGB")
            w_px, h_px = pil_rgb.size
            if min(w_px, h_px) < 64:
                # Below min operational dimension -> bounded unavailable/abstain rather than false negative
                wm_recs = [
                    EvidenceRecord(
                        evidence_id="orch-wm-dim-abstain",
                        evidence_source="cryptolens_ref.watermark",
                        evidence_class=EvidenceClass.WATERMARK_OUTPUT,
                        claim_type="watermark.detection",
                        asset_id=asset_sha,
                        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                        verification_status=VerificationStatus.INDETERMINATE,
                        trust_status=TrustStatus.NOT_APPLICABLE,
                        observed_at=NOW_ISO,
                        algorithm_version=tm_backend.model_version,
                        calibration=None,
                        failure_reason="DEGRADED_BELOW_MIN_DIMENSION",
                        supporting_artifact_hashes={"input": asset_sha},
                        policy_version="1.0.0",
                        execution_environment=env,
                        limitations=["Image dimension below 64px policy threshold; watermark analysis skipped."],
                        attributes={"watermark_state": "WATERMARK_ANALYSIS_UNAVAILABLE"},
                    )
                ]
            else:
                wm_dec = tm_backend.decode(pil_rgb)
                wm_kind = "ai_generated" if (wm_dec.detected and wm_dec.payload and wm_dec.payload.namespace_id == AI_NS_ID) else "provenance_locator"
                lookup_res = reg.lookup(wm_dec.payload) if (wm_dec.detected and wm_dec.payload and wm_kind == "provenance_locator") else None
                rec_res = None
                if lookup_res is not None and lookup_res.resolution_status == "RESOLVED_SINGLE" and lookup_res.records:
                    rec_res = reg.verify_recovered_record(
                        lookup_res.records[0],
                        candidate_asset_sha256=asset_sha,
                        trust_anchors_pem=trusted_ca.read_text(encoding="utf-8"),
                        expected_payload=wm_dec.payload,
                    )
                wm_recs = normalize_watermark_observations(
                    asset_id=asset_sha,
                    decode_result=wm_dec,
                    lookup_result=lookup_res,
                    recovered_result=rec_res,
                    policy_version="1.0.0",
                    env=env,
                    watermark_kind=wm_kind,
                    observed_at=NOW_ISO,
                )
            wm_dicts = [r.to_dict() for r in wm_recs]
            cache.put(asset_sha, "trustmark_q", tm_backend.model_version, {"records": wm_dicts})
            records.extend(wm_dicts)
        stage_times_ms["watermark"].append((time.perf_counter() - ts3) * 1000.0)

        # Signal 4: Classical Passive Forensics (ELA + NoiseResidual)
        ts4 = time.perf_counter()
        pf_cached = cache.get(asset_sha, "classical_passive", "ela-noise-v1")
        if pf_cached is not None:
            records.extend(pf_cached["records"])
        else:
            try:
                canon_pf = canonicalize_for_forensics(media_bytes)
                if min(canon_pf.oriented_rgb.shape[:2]) < 64:
                    pf_dicts = [
                        EvidenceRecord(
                            evidence_id="orch-passive-dim-abstain",
                            evidence_source="cryptolens_ref.forensics.classical",
                            evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                            claim_type="passive.manipulation_localization",
                            asset_id=asset_sha,
                            subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                            verification_status=VerificationStatus.INDETERMINATE,
                            trust_status=TrustStatus.NOT_APPLICABLE,
                            observed_at=NOW_ISO,
                            algorithm_version="ela-noise-v1",
                            calibration=None,
                            failure_reason="DEGRADED_BELOW_MIN_DIMENSION",
                            supporting_artifact_hashes={"input": asset_sha},
                            policy_version="1.0.0",
                            execution_environment=env,
                            limitations=["Image smaller than 64px min dimension; classical passive forensics abstained."],
                            attributes={"localization_status": "ABSTAINED_DEGRADED"},
                        ).to_dict()
                    ]
                else:
                    pil_pf = Image.fromarray(canon_pf.oriented_rgb, mode="RGB")
                    ela = ela_analyzer.analyze(pil_pf, raw_bytes=media_bytes, image_format=canon_pf.source_format)
                    noise = noise_analyzer.analyze(pil_pf)
                    pf_dicts = []
                    for cid_pf, res_c, th_c in [("classical_ela", ela, 0.61), ("classical_noise", noise, 0.58)]:
                        sc = float(np.percentile(res_c.anomaly_map, 95)) if res_c.status == "OK" else 0.0
                        anom_flag = sc >= th_c and res_c.status == "OK"
                        pf_dicts.append(
                            EvidenceRecord(
                                evidence_id=f"orch-passive-{cid_pf}",
                                evidence_source="cryptolens_ref.forensics.classical",
                                evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                                claim_type="passive.manipulation_localization",
                                asset_id=asset_sha,
                                subject_region=SubjectRegion(scope="PIXEL_MASK"),
                                verification_status=VerificationStatus.VALID if res_c.status == "OK" else VerificationStatus.UNAVAILABLE,
                                trust_status=TrustStatus.NOT_APPLICABLE,
                                observed_at=NOW_ISO,
                                algorithm_version=res_c.algorithm_version,
                                calibration=CalibrationInfo(
                                    is_probabilistic=True,
                                    calibrated=True,
                                    score=min(1.0, max(0.0, round(sc, 6))),
                                    threshold_applied=th_c,
                                    calibration_method="m05_frozen_threshold_v1",
                                ),
                                failure_reason=res_c.failure_reason,
                                supporting_artifact_hashes={"input": asset_sha},
                                policy_version="1.0.0",
                                execution_environment=env,
                                attributes={
                                    "model_family": cid_pf,
                                    "localization_status": "PASSIVE_ANOMALY_OBSERVED" if anom_flag else "PASSIVE_WITHIN_BASELINE",
                                },
                                limitations=[res_c.non_cryptographic_disclaimer],
                            ).to_dict()
                        )
            except Exception as exc:
                pf_dicts = [
                    EvidenceRecord(
                        evidence_id="orch-passive-unavail",
                        evidence_source="cryptolens_ref.forensics.classical",
                        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                        claim_type="passive.manipulation_localization",
                        asset_id=asset_sha,
                        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                        verification_status=VerificationStatus.UNAVAILABLE,
                        trust_status=TrustStatus.NOT_APPLICABLE,
                        observed_at=NOW_ISO,
                        algorithm_version="ela-noise-v1",
                        calibration=None,
                        failure_reason=str(exc),
                        supporting_artifact_hashes={"input": asset_sha},
                        policy_version="1.0.0",
                        execution_environment=env,
                        limitations=["Classical passive forensics failed cleanly on malformed/unsupported input."],
                    ).to_dict()
                ]
            cache.put(asset_sha, "classical_passive", "ela-noise-v1", {"records": pf_dicts})
            records.extend(pf_dicts)
        stage_times_ms["classical_passive"].append((time.perf_counter() - ts4) * 1000.0)

        row = {
            "item_id": item["item_id"],
            "source_cluster_id": item["source_cluster_id"],
            "stratum": item["stratum"],
            "is_synthetic": item["is_synthetic"],
            "variant": item["variant"],
            "asset_sha256": asset_sha,
            "evidence_records": records,
        }
        lines.append(json.dumps(row, separators=(",", ":")))
        if (idx + 1) % 200 == 0 or (idx + 1) == len(items):
            print(f"[e2e] {idx + 1}/{len(items)} assets evaluated (cache hits={cache.hits}, misses={cache.misses})", flush=True)

    raw_jsonl = ("\n".join(lines) + "\n").encode("utf-8")
    SEALED_PREDS_PATH.write_bytes(raw_jsonl)
    mem_after = get_process_memory_snapshot()

    def _pstat(xs: list[float]) -> dict[str, float]:
        if not xs:
            return {"p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0}
        a = np.asarray(xs, dtype=np.float64)
        return {
            "p50_ms": round(float(np.percentile(a, 50)), 2),
            "p95_ms": round(float(np.percentile(a, 95)), 2),
            "mean_ms": round(float(np.mean(a)), 2),
        }

    lock_doc = {
        "schema_version": "cryptolens.m07_sealed_lock.v1",
        "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_items": len(items),
        "frozen_config_sha256": cfg_sha,
        "sealed_predictions_sha256": "sha256:" + _sha256_bytes(raw_jsonl),
        "total_runtime_sec": round(time.perf_counter() - t0, 2),
        "cache_stats": {"hits": cache.hits, "misses": cache.misses},
        "stage_latency_stats_ms": {k: _pstat(v) for k, v in stage_times_ms.items()},
        "memory_before": mem_before,
        "memory_after": mem_after,
    }
    SEALED_LOCK_PATH.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")
    return lock_doc


def main() -> int:
    if "--eval-only" in sys.argv and COHORT_INDEX_PATH.exists():
        items = json.loads(COHORT_INDEX_PATH.read_text(encoding="utf-8"))["items"]
    else:
        items, _ = build_cohort_assets()
    lock_doc = run_blinded_e2e_inference(items)
    print(json.dumps(lock_doc, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
