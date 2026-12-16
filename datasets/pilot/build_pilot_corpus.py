"""M01-T10: Deterministic synthetic pilot dataset generator with strict source-split isolation.

Generates 100% synthetic, investigator-owned pilot assets (explicitly marked synthetic; not for
real-world accuracy claims) and ephemeral research-only C2PA signatures (no private keys saved).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image

PILOT_DIR = Path(__file__).resolve().parent
ASSETS_DIR = PILOT_DIR / "assets"
MASKS_DIR = PILOT_DIR / "masks"
ASSETS_DIR.mkdir(parents=True, exist_ok=True)
MASKS_DIR.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_source_array(seed: int, size: int = 256) -> np.ndarray:
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:size, 0:size]
    r = ((np.sin(x / (12.0 + seed)) * 0.5 + 0.5) * 200 + rng.integers(0, 30, (size, size))).clip(0, 255).astype(np.uint8)
    g = ((np.cos(y / (15.0 + seed)) * 0.5 + 0.5) * 200 + rng.integers(0, 30, (size, size))).clip(0, 255).astype(np.uint8)
    b = (((x + y) / (2.0 * size)) * 220 + rng.integers(0, 25, (size, size))).clip(0, 255).astype(np.uint8)
    return np.stack([r, g, b], axis=-1)


def ephemeral_research_signer():
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Pilot CA (NON-PROD)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "cryptolens-pilot-ca.test"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(True, True, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    lname = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Pilot Leaf (NON-PROD)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "cryptolens-pilot-leaf.test"),
    ])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(lname).issuer_name(ca_name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    chain = (leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
    kpem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return chain, kpem


def main():
    chain_pem, key_pem = ephemeral_research_signer()
    records = []

    sources = [
        ("src_00", 1000, "pilot_dev"),
        ("src_01", 1001, "pilot_dev"),
        ("src_02", 1002, "pilot_dev"),
        ("src_03", 1003, "pilot_dev"),
        ("src_04", 1004, "pilot_eval"),
        ("src_05", 1005, "pilot_eval"),
    ]

    for src_id, seed, split in sources:
        base_arr = make_source_array(seed, 256)
        donor_arr = make_source_array(seed + 500, 256)

        # 1. Clean original PNG
        p_clean = ASSETS_DIR / f"{src_id}_clean.png"
        Image.fromarray(base_arr).save(p_clean, format="PNG")
        records.append({
            "asset_id": f"{src_id}_clean", "source_id": src_id, "split": split,
            "transform_id": "T0_clean", "parent_asset_id": None, "seed": seed,
            "file": str(p_clean.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_clean),
            "mask_file": None, "mask_sha256": None,
            "ground_truth_label": "authentic_unclaimed", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 2. Benign JPEG Q=80
        p_jpg = ASSETS_DIR / f"{src_id}_jpeg80.jpg"
        Image.fromarray(base_arr).save(p_jpg, format="JPEG", quality=80)
        records.append({
            "asset_id": f"{src_id}_jpeg80", "source_id": src_id, "split": split,
            "transform_id": "T1_benign_jpeg80", "parent_asset_id": f"{src_id}_clean", "seed": seed,
            "file": str(p_jpg.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_jpg),
            "mask_file": None, "mask_sha256": None,
            "ground_truth_label": "benign_recompressed", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 3. Benign crop & resize (192x192 -> 160x160)
        p_crop = ASSETS_DIR / f"{src_id}_crop_resize.png"
        Image.fromarray(base_arr[32:224, 32:224]).resize((160, 160), Image.Resampling.BILINEAR).save(p_crop, format="PNG")
        records.append({
            "asset_id": f"{src_id}_crop_resize", "source_id": src_id, "split": split,
            "transform_id": "T2_benign_crop_resize", "parent_asset_id": f"{src_id}_clean", "seed": seed,
            "file": str(p_crop.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_crop),
            "mask_file": None, "mask_sha256": None,
            "ground_truth_label": "benign_geometry", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 4. Controlled splicing + mask
        sp_arr = base_arr.copy()
        sp_arr[64:128, 64:128] = donor_arr[64:128, 64:128]
        sp_mask = np.zeros((256, 256), dtype=np.uint8)
        sp_mask[64:128, 64:128] = 255
        p_sp = ASSETS_DIR / f"{src_id}_splice.png"
        m_sp = MASKS_DIR / f"{src_id}_splice_mask.png"
        Image.fromarray(sp_arr).save(p_sp, format="PNG")
        Image.fromarray(sp_mask, mode="L").save(m_sp, format="PNG")
        records.append({
            "asset_id": f"{src_id}_splice", "source_id": src_id, "split": split,
            "transform_id": "T9_splice", "parent_asset_id": f"{src_id}_clean", "seed": seed,
            "file": str(p_sp.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_sp),
            "mask_file": str(m_sp.relative_to(PILOT_DIR).as_posix()), "mask_sha256": sha256_file(m_sp),
            "ground_truth_label": "manipulated_splice", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 5. Copy-move + mask
        cm_arr = base_arr.copy()
        cm_arr[160:208, 160:208] = base_arr[20:68, 20:68]
        cm_mask = np.zeros((256, 256), dtype=np.uint8)
        cm_mask[160:208, 160:208] = 255
        p_cm = ASSETS_DIR / f"{src_id}_copymove.png"
        m_cm = MASKS_DIR / f"{src_id}_copymove_mask.png"
        Image.fromarray(cm_arr).save(p_cm, format="PNG")
        Image.fromarray(cm_mask, mode="L").save(m_cm, format="PNG")
        records.append({
            "asset_id": f"{src_id}_copymove", "source_id": src_id, "split": split,
            "transform_id": "T9_copymove", "parent_asset_id": f"{src_id}_clean", "seed": seed,
            "file": str(p_cm.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_cm),
            "mask_file": str(m_cm.relative_to(PILOT_DIR).as_posix()), "mask_sha256": sha256_file(m_cm),
            "ground_truth_label": "manipulated_copymove", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 6. Controlled region replacement + mask
        rep_arr = base_arr.copy()
        rep_arr[96:144, 144:192] = np.array([180, 90, 210], dtype=np.uint8)
        rep_mask = np.zeros((256, 256), dtype=np.uint8)
        rep_mask[96:144, 144:192] = 255
        p_rep = ASSETS_DIR / f"{src_id}_region_replace.png"
        m_rep = MASKS_DIR / f"{src_id}_region_replace_mask.png"
        Image.fromarray(rep_arr).save(p_rep, format="PNG")
        Image.fromarray(rep_mask, mode="L").save(m_rep, format="PNG")
        records.append({
            "asset_id": f"{src_id}_region_replace", "source_id": src_id, "split": split,
            "transform_id": "T9_region_replace", "parent_asset_id": f"{src_id}_clean", "seed": seed,
            "file": str(p_rep.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_rep),
            "mask_file": str(m_rep.relative_to(PILOT_DIR).as_posix()), "mask_sha256": sha256_file(m_rep),
            "ground_truth_label": "manipulated_region_replace", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 7. Research-signed C2PA JPEG
        p_c2pa = ASSETS_DIR / f"{src_id}_c2pa_signed.jpg"
        signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, chain_pem, key_pem, None))
        builder = c2pa.Builder({
            "claim_generator_info": [{"name": "CRYPTOLENS-Pilot", "version": "0.1.0"}],
            "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
        })
        builder.sign_file(str(p_jpg), str(p_c2pa), signer)
        signer.close()
        builder.close()
        records.append({
            "asset_id": f"{src_id}_c2pa_signed", "source_id": src_id, "split": split,
            "transform_id": "T0_c2pa_signed", "parent_asset_id": f"{src_id}_jpeg80", "seed": seed,
            "file": str(p_c2pa.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_c2pa),
            "mask_file": None, "mask_sha256": None,
            "ground_truth_label": "signed_research_only", "is_synthetic": True, "license": "CC0-1.0",
        })

        # 8. Metadata-stripped JPEG from signed asset
        p_strip = ASSETS_DIR / f"{src_id}_stripped.jpg"
        Image.open(p_c2pa).save(p_strip, format="JPEG", quality=92)
        records.append({
            "asset_id": f"{src_id}_stripped", "source_id": src_id, "split": split,
            "transform_id": "T4_metadata_stripped", "parent_asset_id": f"{src_id}_c2pa_signed", "seed": seed,
            "file": str(p_strip.relative_to(PILOT_DIR).as_posix()), "sha256": sha256_file(p_strip),
            "mask_file": None, "mask_sha256": None,
            "ground_truth_label": "stripped_provenance_benign_content", "is_synthetic": True, "license": "CC0-1.0",
        })

    # Verify zero split leakage
    dev_sources = {r["source_id"] for r in records if r["split"] == "pilot_dev"}
    eval_sources = {r["source_id"] for r in records if r["split"] == "pilot_eval"}
    dev_hashes = {r["sha256"] for r in records if r["split"] == "pilot_dev"}
    eval_hashes = {r["sha256"] for r in records if r["split"] == "pilot_eval"}
    assert dev_sources.isdisjoint(eval_sources), "Source leakage across splits!"
    assert dev_hashes.isdisjoint(eval_hashes), "Hash leakage across splits!"

    manifest = {
        "schema_version": "1.0.0",
        "corpus_name": "cryptolens-synthetic-pilot-v1",
        "is_synthetic_warning": "100% synthetic procedural pilot corpus; MUST NOT be used to claim real-world photographic accuracy.",
        "source_count": len(sources),
        "total_assets": len(records),
        "split_counts": {
            "pilot_dev": sum(1 for r in records if r["split"] == "pilot_dev"),
            "pilot_eval": sum(1 for r in records if r["split"] == "pilot_eval"),
        },
        "leakage_check": "PASS (0 shared source_id, 0 shared sha256)",
        "records": records,
    }
    (PILOT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated pilot corpus: {len(records)} assets across {len(sources)} sources; leakage_check=PASS")


if __name__ == "__main__":
    main()
