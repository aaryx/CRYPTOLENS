"""M05-T12 Adversarial Robustness, Boundary Conditions, and Watermark Interference Experiment."""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, generate_random_locator_payload

MANIFEST_PATH = ROOT / "datasets" / "forensics" / "manifest.json"
FROZEN_CAL_PATH = ROOT / "experiments" / "forensics-benchmark" / "frozen_calibration_v1.json"
OUT_PATH = ROOT / "experiments" / "forensics-benchmark" / "adversarial_forensics_results.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"


def _encode_jpeg(img: Image.Image, quality: int) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def _encode_png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="PNG")
    return buf.getvalue()


def _transform_variants(pil_img: Image.Image, raw_bytes: bytes, *, is_manip: bool) -> dict[str, tuple[bytes, str]]:
    """Build >= 15 deterministic transformation families preserving ground-truth label separation."""
    w, h = pil_img.size
    rng = np.random.default_rng(42)
    variants: dict[str, tuple[bytes, str]] = {}

    # 1-4: JPEG recompression sweep Q90, Q70, Q50, Q35
    for q in (90, 70, 50, 35):
        variants[f"jpeg_q{q}"] = (_encode_jpeg(pil_img, q), "degrade")

    # 5: Double JPEG (Q85 -> Q60)
    j85 = Image.open(io.BytesIO(_encode_jpeg(pil_img, 85))).convert("RGB")
    variants["double_jpeg_q85_q60"] = (_encode_jpeg(j85, 60), "degrade")

    # 6: Downscale 0.5x + upsample
    half = pil_img.resize((max(32, w // 2), max(32, h // 2)), resample=Image.Resampling.BILINEAR)
    variants["scale_0.5x_up"] = (_encode_png(half.resize((w, h), resample=Image.Resampling.BICUBIC)), "degrade")

    # 7: Center crop 75%
    cw, ch = max(48, int(w * 0.75)), max(48, int(h * 0.75))
    x0, y0 = (w - cw) // 2, (h - ch) // 2
    variants["crop_center_75pct"] = (_encode_png(pil_img.crop((x0, y0, x0 + cw, y0 + ch))), "degrade")

    # 8: Gaussian blur sigma=1.5
    variants["gaussian_blur_s1.5"] = (_encode_png(pil_img.filter(ImageFilter.GaussianBlur(radius=1.5))), "degrade")

    # 9: Additive Gaussian noise sigma=10
    arr = np.asarray(pil_img.convert("RGB"), dtype=np.float32)
    noisy = np.clip(arr + rng.normal(0.0, 10.0, size=arr.shape), 0, 255).astype(np.uint8)
    variants["gaussian_noise_s10"] = (_encode_png(Image.fromarray(noisy, mode="RGB")), "degrade")

    # 10: Brightness +20%
    variants["brightness_1.2x"] = (_encode_png(ImageEnhance.Brightness(pil_img).enhance(1.2)), "degrade")

    # 11: Contrast +25%
    variants["contrast_1.25x"] = (_encode_png(ImageEnhance.Contrast(pil_img).enhance(1.25)), "degrade")

    # 12: Color saturation 1.3x
    variants["color_jitter_1.3x"] = (_encode_png(ImageEnhance.Color(pil_img).enhance(1.3)), "degrade")

    # 13: Small rotation 5 deg
    variants["rotate_5deg"] = (_encode_png(pil_img.rotate(5, resample=Image.Resampling.BILINEAR)), "degrade")

    # 14: Screenshot recapture chain (slight scale 0.9x + Q82 JPEG)
    scr = pil_img.resize((max(48, int(w * 0.9)), max(48, int(h * 0.9))), resample=Image.Resampling.BILINEAR)
    variants["screenshot_chain_q82"] = (_encode_jpeg(scr, 82), "degrade")

    # 15: PNG lossless re-save
    variants["png_lossless_resave"] = (_encode_png(pil_img), "degrade")

    # 16: EXIF Orientation 6 tag transform
    ex_buf = io.BytesIO()
    exif = Image.Exif()
    exif[0x0112] = 6
    pil_img.convert("RGB").save(ex_buf, format="JPEG", quality=92, exif=exif)
    variants["exif_orient_6"] = (ex_buf.getvalue(), "degrade")

    if not is_manip:
        # 17: Micro boundary-straddling splice (< 2% area)
        mod = arr.copy()
        patch_h = max(8, int(round((h * w * 0.015) ** 0.5)))
        mod[:patch_h, w // 2 : w // 2 + patch_h] = np.clip(mod[-patch_h:, :patch_h] + 35, 0, 255)
        variants["small_border_splice_1.5pct"] = (_encode_jpeg(Image.fromarray(mod.astype(np.uint8)), 90), "adversarial_small_edit")

        # 18: Flat-texture patch clone (low-texture challenge)
        flat = arr.copy()
        flat_blk = np.full((32, 32, 3), np.mean(flat[8:40, 8:40], axis=(0, 1)), dtype=np.float32)
        flat[h // 3 : h // 3 + 32, w // 3 : w // 3 + 32] = flat_blk
        variants["flat_texture_overwrite"] = (_encode_jpeg(Image.fromarray(flat.astype(np.uint8)), 92), "adversarial_flat_edit")

    return variants


def _ephemeral_cert_and_key() -> tuple[bytes, bytes]:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M05 Research CA *.test")])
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
    ln = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "creator.m05.cryptolens.test")])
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
    chain_pem = lc.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return chain_pem, key_pem


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--c2pa-only", action="store_true")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    frozen = json.loads(FROZEN_CAL_PATH.read_text(encoding="utf-8"))["detectors"]["trufor_research"]
    pol_cfg = LocalizationPolicyConfig(
        image_threshold=frozen["image_threshold"],
        pixel_threshold=frozen["pixel_threshold"],
        calibrated=True,
        calibration_method="platt_l2",
        platt_coef=frozen["platt_coef"],
        platt_intercept=frozen["platt_intercept"],
        ece=frozen["calibration_ece"],
        empirical_fpr=frozen["calibration_empirical_fpr"],
    )

    backend = OfflineForensicOnnxBackend(allow_research_models=True, intra_op_threads=4)
    ela = ElaAnalyzer(resave_quality=90)
    noise = NoiseResidualAnalyzer(block_size=16)

    # Select representative pilot_eval assets (4 authentic/benign, 4 locally manipulated across splicing/copy_move/inpainting_removal/object_insertion)
    corpus_dir = ROOT / "datasets" / "forensics"
    records = manifest["records"]
    auth_assets = [a for a in records if a["split"] == "pilot_eval" and a["ground_truth_category"] == "authentic"][:4]
    manip_assets = [a for a in records if a["split"] == "pilot_eval" and a["ground_truth_category"] in ("splicing", "copy_move", "inpainting_removal", "object_insertion")][:4]
    selected = auth_assets + manip_assets

    if args.c2pa_only:
        existing = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        c2pa_auth_deltas = []
        c2pa_manip_deltas = []
        chain_pem, key_pem = _ephemeral_cert_and_key()
        with tempfile.TemporaryDirectory() as td:
            cert_p = Path(td) / "cert.pem"
            key_p = Path(td) / "key.pem"
            cert_p.write_bytes(chain_pem)
            key_p.write_bytes(key_pem)
            for idx, a in enumerate(selected):
                raw = (corpus_dir / a["file"]).read_bytes()
                is_manip = a["ground_truth_category"] != "authentic"
                canon0 = canonicalize_for_forensics(raw)
                loc0 = analyze_passive_localization(canon0, backend.run_trufor(canon0, align=32), pol_cfg)
                in_p = Path(td) / f"in_{idx}.png"
                out_p = Path(td) / f"signed_{idx}.png"
                in_p.write_bytes(_encode_png(Image.fromarray(canon0.oriented_rgb)))
                proc = subprocess.run(
                    [str(RUST_BIN), "sign", "--input", str(in_p), "--output", str(out_p), "--cert", str(cert_p), "--key", str(key_p)],
                    capture_output=True, text=True, timeout=20, check=True,
                )
                canon_c = canonicalize_for_forensics(out_p.read_bytes())
                loc_c = analyze_passive_localization(canon_c, backend.run_trufor(canon_c, align=32), pol_cfg)
                dc = round((loc_c.calibrated_score or 0.0) - (loc0.calibrated_score or 0.0), 6)
                (c2pa_manip_deltas if is_manip else c2pa_auth_deltas).append(dc)
        existing["c2pa_signing_interference"] = {
            "authentic_pixel_deltas": c2pa_auth_deltas,
            "manipulated_pixel_deltas": c2pa_manip_deltas,
            "max_abs_score_delta": round(float(max([abs(x) for x in (c2pa_auth_deltas + c2pa_manip_deltas)] or [0.0])), 6),
        }
        OUT_PATH.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        print("Updated c2pa_signing_interference:", existing["c2pa_signing_interference"])
        return 0

    family_records: dict[str, dict[str, list[Any]]] = {}

    for a in selected:
        raw = (corpus_dir / a["file"]).read_bytes()
        pil_img = Image.open(io.BytesIO(raw)).convert("RGB")
        is_manip = a["ground_truth_category"] != "authentic"
        variants = _transform_variants(pil_img, raw, is_manip=is_manip)

        # Baseline unmodified score
        base_canon = canonicalize_for_forensics(raw)
        base_loc = analyze_passive_localization(base_canon, backend.run_trufor(base_canon, align=32), pol_cfg)
        base_score = base_loc.calibrated_score or 0.0

        for fname, (vbytes, kind) in variants.items():
            frec = family_records.setdefault(fname, {"kind": kind, "scores_auth": [], "scores_manip": [], "deltas": [], "flags": [], "ela_scores": [], "rel_means": []})
            vcanon = canonicalize_for_forensics(vbytes)
            loc = analyze_passive_localization(vcanon, backend.run_trufor(vcanon, align=32), pol_cfg)
            sc = loc.calibrated_score or 0.0
            flagged = int(loc.decision_label == "PASSIVE_ANOMALY_FLAGGED")
            eres = ela.analyze(Image.fromarray(vcanon.oriented_rgb), raw_bytes=vbytes, image_format=vcanon.source_format)
            ela_sc = float(np.percentile(eres.anomaly_map, 95))

            if kind in ("adversarial_small_edit", "adversarial_flat_edit"):
                frec["scores_manip"].append(sc)
                frec["deltas"].append(sc - base_score)
                frec["flags"].append(flagged)
            elif is_manip:
                frec["scores_manip"].append(sc)
                frec["deltas"].append(sc - base_score)
                frec["flags"].append(flagged)
            else:
                frec["scores_auth"].append(sc)
                frec["deltas"].append(sc - base_score)
                frec["flags"].append(flagged)
            frec["ela_scores"].append(ela_sc)
            frec["rel_means"].append(float(loc.spatial_summary["mean_reliability"] or 0.0))

    # Family 19 & 20: TrustMark Q Watermark & C2PA Signing Interference Experiment (matched pairs!)
    wm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)
    wm_auth_diffs = []
    wm_manip_diffs = []
    wm_ela_diffs = []
    c2pa_auth_diffs = []
    c2pa_manip_diffs = []

    with tempfile.TemporaryDirectory() as td:
        for idx, a in enumerate(selected):
            raw = (corpus_dir / a["file"]).read_bytes()
            is_manip = a["ground_truth_category"] != "authentic"
            canon0 = canonicalize_for_forensics(raw)
            loc0 = analyze_passive_localization(canon0, backend.run_trufor(canon0, align=32), pol_cfg)
            ela0 = float(np.percentile(ela.analyze(Image.fromarray(canon0.oriented_rgb)).anomaly_map, 95))

            # Watermark embedding (creator_opt_in=True)
            payload = generate_random_locator_payload()
            wm_pil = wm_backend.encode(Image.fromarray(canon0.oriented_rgb), payload, strength=1.0, creator_opt_in=True)
            wm_bytes = _encode_png(wm_pil)
            canon_wm = canonicalize_for_forensics(wm_bytes)
            loc_wm = analyze_passive_localization(canon_wm, backend.run_trufor(canon_wm, align=32), pol_cfg)
            ela_wm = float(np.percentile(ela.analyze(wm_pil).anomaly_map, 95))

            delta_wm = (loc_wm.calibrated_score or 0.0) - (loc0.calibrated_score or 0.0)
            wm_ela_diffs.append(ela_wm - ela0)
            if is_manip:
                wm_manip_diffs.append({"asset": a["asset_id"], "before": round(loc0.calibrated_score or 0.0, 4), "after": round(loc_wm.calibrated_score or 0.0, 4), "delta": round(delta_wm, 4)})
            else:
                wm_auth_diffs.append({"asset": a["asset_id"], "before": round(loc0.calibrated_score or 0.0, 4), "after": round(loc_wm.calibrated_score or 0.0, 4), "delta": round(delta_wm, 4)})

            # C2PA signed asset using ephemeral test keypair
            if RUST_BIN.exists():
                chain_pem, key_pem = _ephemeral_cert_and_key()
                cert_p = Path(td) / f"cert_{idx}.pem"
                key_p = Path(td) / f"key_{idx}.pem"
                cert_p.write_bytes(chain_pem)
                key_p.write_bytes(key_pem)
                in_p = Path(td) / f"in_{idx}.png"
                out_p = Path(td) / f"signed_{idx}.png"
                in_p.write_bytes(_encode_png(Image.fromarray(canon0.oriented_rgb)))
                proc = subprocess.run(
                    [str(RUST_BIN), "sign", "--input", str(in_p), "--output", str(out_p), "--cert", str(cert_p), "--key", str(key_p)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode == 0 and out_p.exists():
                    cbytes = out_p.read_bytes()
                    canon_c2pa = canonicalize_for_forensics(cbytes)
                    loc_c = analyze_passive_localization(canon_c2pa, backend.run_trufor(canon_c2pa, align=32), pol_cfg)
                    dc = (loc_c.calibrated_score or 0.0) - (loc0.calibrated_score or 0.0)
                    (c2pa_manip_diffs if is_manip else c2pa_auth_diffs).append(round(dc, 6))

    summary_families: dict[str, Any] = {}
    for fname, rec in family_records.items():
        summary_families[fname] = {
            "kind": rec["kind"],
            "n_samples": len(rec["deltas"]),
            "mean_score_authentic": round(float(np.mean(rec["scores_auth"])), 4) if rec["scores_auth"] else None,
            "mean_score_manipulated": round(float(np.mean(rec["scores_manip"])), 4) if rec["scores_manip"] else None,
            "mean_score_delta_vs_unmodified": round(float(np.mean(rec["deltas"])), 4),
            "mean_ela_p95": round(float(np.mean(rec["ela_scores"])), 4),
            "mean_trufor_reliability": round(float(np.mean(rec["rel_means"])), 4),
        }

    out_payload = {
        "schema_version": "cryptolens.adversarial_forensics.v1",
        "num_transformation_families": len(summary_families) + 2,
        "selected_pilot_eval_assets": [a["asset_id"] for a in selected],
        "families": summary_families,
        "trustmark_watermark_interference": {
            "authentic_pairs": wm_auth_diffs,
            "manipulated_pairs": wm_manip_diffs,
            "mean_authentic_delta": round(float(np.mean([x["delta"] for x in wm_auth_diffs])), 5) if wm_auth_diffs else None,
            "mean_manipulated_delta": round(float(np.mean([x["delta"] for x in wm_manip_diffs])), 5) if wm_manip_diffs else None,
            "mean_ela_p95_delta": round(float(np.mean(wm_ela_diffs)), 5) if wm_ela_diffs else None,
        },
        "c2pa_signing_interference": {
            "authentic_pixel_deltas": c2pa_auth_diffs,
            "manipulated_pixel_deltas": c2pa_manip_diffs,
            "max_abs_score_delta": round(float(max([abs(x) for x in (c2pa_auth_diffs + c2pa_manip_diffs)] or [0.0])), 6),
        },
    }
    OUT_PATH.write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")
    print(f"Adversarial forensics evaluated {out_payload['num_transformation_families']} families -> {OUT_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
