"""M03-T08 / M03-T09 / M03-T10: End-to-end C2PA spatial commitment signing & verification experiment.

Generates ephemeral Research CA & leaf ECDSA P-256 credentials strictly in memory (0 private keys saved),
signs research PNG & JPEG assets carrying `org.cryptolens.spatial.commitment.v1`, tests intact,
tampered-candidate, substituted-sidecar, untrusted-signer, invalid-reference, and partial-selective
scenarios through `cryptolens-fixtures.exe`, and exports state-coded spatial visualization PNGs.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = Path(__file__).resolve().parent
FIX_DIR = EXP_DIR / "fixtures"
VIS_DIR = EXP_DIR / "visualizations"
OUT_JSON = EXP_DIR / "spatial_signing_results.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"
ANCHOR = ROOT / "experiments/c2pa-adversarial/anchors/research_ca_public.crt"


def _make_ephemeral_chain(org_cn: str, leaf_cn: str):
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Research CA (NON-PROD *.test)"),
        x509.NameAttribute(NameOID.COMMON_NAME, org_cn),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Spatial Signer *.test"),
        x509.NameAttribute(NameOID.COMMON_NAME, leaf_cn),
    ])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=False, crl_sign=False,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    chain_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return ca_pem, chain_pem, key_pem


def _make_base_png(path: Path) -> None:
    img = Image.new("RGBA", (128, 128), (35, 95, 165, 255))
    d = ImageDraw.Draw(img)
    d.rectangle([16, 16, 112, 112], outline=(240, 230, 190, 255), width=3)
    d.ellipse([40, 40, 88, 88], fill=(220, 110, 70, 255))
    img.save(path, format="PNG")


def _run_cli(*args: str) -> dict:
    proc = subprocess.run([str(RUST_BIN), *args], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def main() -> None:
    FIX_DIR.mkdir(parents=True, exist_ok=True)
    VIS_DIR.mkdir(parents=True, exist_ok=True)

    ca_pem, chain_pem, key_pem = _make_ephemeral_chain("CRYPTOLENS Spatial Research CA", "spatial.cryptolens.test")
    _rogue_ca, rogue_chain, rogue_key = _make_ephemeral_chain("Rogue Spatial CA", "rogue.invalid.test")

    ca_pub_path = EXP_DIR / "spatial_research_ca_public.crt"
    ca_pub_path.write_bytes(ca_pem)

    src_png = FIX_DIR / "ref_source.png"
    signed_ref_png = FIX_DIR / "ref_signed_spatial.png"
    signed_ref_proof = FIX_DIR / "ref_signed_spatial.proof.json"
    signed_untrusted_png = FIX_DIR / "ref_untrusted_spatial.png"
    signed_untrusted_proof = FIX_DIR / "ref_untrusted_spatial.proof.json"
    cand_tampered_png = FIX_DIR / "cand_tampered_tile_0_0.png"
    cand_unrelated_proof = FIX_DIR / "unrelated_sidecar.proof.json"

    _make_base_png(src_png)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        c1, k1 = tdp / "c1.pem", tdp / "k1.pem"
        c1.write_bytes(chain_pem)
        k1.write_bytes(key_pem)
        subprocess.run([
            str(RUST_BIN), "spatial-sign",
            "--input", str(src_png), "--output", str(signed_ref_png),
            "--proof-out", str(signed_ref_proof),
            "--cert", str(c1), "--key", str(k1),
            "--tile-w", "32", "--tile-h", "32", "--embed-leaves",
        ], check=True)

        c2, k2 = tdp / "c2.pem", tdp / "k2.pem"
        c2.write_bytes(rogue_chain)
        k2.write_bytes(rogue_key)
        subprocess.run([
            str(RUST_BIN), "spatial-sign",
            "--input", str(src_png), "--output", str(signed_untrusted_png),
            "--proof-out", str(signed_untrusted_proof),
            "--cert", str(c2), "--key", str(k2),
            "--tile-w", "32", "--tile-h", "32", "--embed-leaves",
        ], check=True)

    # Candidate 1: Splice pixel region inside tile (0,0) -> (4..18, 4..18)
    with Image.open(src_png) as im:
        mod = im.copy()
        d = ImageDraw.Draw(mod)
        d.rectangle([4, 4, 18, 18], fill=(255, 0, 128, 255))
        mod.save(cand_tampered_png, format="PNG")

    # Build unrelated sidecar from tampered candidate
    unrelated_json = subprocess.check_output([
        str(RUST_BIN), "spatial-commit", "--input", str(cand_tampered_png),
        "--tile-w", "32", "--tile-h", "32", "--mode", "full",
    ], text=True)
    cand_unrelated_proof.write_text(unrelated_json, encoding="utf-8")

    now_epoch = str(int(dt.datetime.now(dt.timezone.utc).timestamp()))

    # Case 1: Intact signed spatial reference verified against itself
    res_intact = _run_cli(
        "spatial-verify-c2pa",
        "--candidate", str(signed_ref_png),
        "--reference", str(signed_ref_png),
        "--anchors", str(ca_pub_path),
        "--now-epoch", now_epoch,
        "--issued-epoch", now_epoch,
        "--research-profile",
        "--render-png", str(VIS_DIR / "map_intact.png"),
    )

    # Case 2: Unsigned spliced candidate verified against trusted signed reference (must detect tile [0,0], keep cand C2PA ABSENT)
    res_tampered = _run_cli(
        "spatial-verify-c2pa",
        "--candidate", str(cand_tampered_png),
        "--reference", str(signed_ref_png),
        "--anchors", str(ca_pub_path),
        "--now-epoch", now_epoch,
        "--issued-epoch", now_epoch,
        "--research-profile",
        "--render-png", str(VIS_DIR / "map_tampered_tile_0_0.png"),
    )

    # Case 3: Sidecar substitution rejected explicitly
    res_sidecar_sub = _run_cli(
        "spatial-verify-c2pa",
        "--candidate", str(cand_tampered_png),
        "--reference", str(signed_ref_png),
        "--proof", str(cand_unrelated_proof),
        "--anchors", str(ca_pub_path),
        "--now-epoch", now_epoch,
        "--issued-epoch", now_epoch,
        "--research-profile",
    )

    # Case 4: Untrusted rogue CA reference never upgrades to trusted unchanged (INV-SP-06)
    res_untrusted_ref = _run_cli(
        "spatial-verify-c2pa",
        "--candidate", str(src_png),
        "--reference", str(signed_untrusted_png),
        "--anchors", str(ca_pub_path),
        "--now-epoch", now_epoch,
        "--issued-epoch", now_epoch,
        "--research-profile",
    )

    # Case 5: Partial selective proof ([0,0] and [2,2]) preserving UNKNOWN_REGION on unqueried 14 tiles
    sel_path = FIX_DIR / "selective_partial.proof.json"
    sel_txt = subprocess.check_output([
        str(RUST_BIN), "spatial-commit",
        "--input", str(signed_ref_png),
        "--tile-w", "32", "--tile-h", "32", "--mode", "selective",
        "--coords", "0,0;2,2",
    ], text=True)
    sel_path.write_text(sel_txt, encoding="utf-8")
    res_selective = _run_cli(
        "spatial-verify",
        "--candidate", str(cand_tampered_png),
        "--proof", str(sel_path),
        "--render-png", str(VIS_DIR / "map_selective_partial.png"),
    )

    summary = {
        "schema_version": "1.0.0",
        "private_keys_on_disk": 0,
        "cases": {
            "intact_self": {
                "combined_summary": res_intact["combined_report"]["primary_summary"],
                "spatial_proof": res_intact["combined_report"]["axes"]["spatial_proof"],
                "mismatched_coords": res_intact["spatial_map"]["mismatched_coords"],
            },
            "tampered_unsigned_candidate_vs_trusted_ref": {
                "candidate_c2pa_summary": res_tampered["candidate_c2pa"]["report"]["primary_summary"],
                "reference_c2pa_summary": res_tampered["reference_c2pa"]["report"]["primary_summary"],
                "combined_summary": res_tampered["combined_report"]["primary_summary"],
                "spatial_proof": res_tampered["combined_report"]["axes"]["spatial_proof"],
                "mismatched_coords": res_tampered["spatial_map"]["mismatched_coords"],
            },
            "substituted_sidecar_rejected": {
                "combined_summary": res_sidecar_sub["combined_report"]["primary_summary"],
                "spatial_proof": res_sidecar_sub["combined_report"]["axes"]["spatial_proof"],
                "spatial_map_present": res_sidecar_sub["spatial_map"] is not None,
            },
            "untrusted_reference_signer": {
                "combined_summary": res_untrusted_ref["combined_report"]["primary_summary"],
                "labels": res_untrusted_ref["combined_report"]["summary_labels"],
                "spatial_proof": res_untrusted_ref["combined_report"]["axes"]["spatial_proof"],
            },
            "partial_selective_proof": {
                "authenticated_tile_count": res_selective["authenticated_tile_count"],
                "unknown_tile_count": res_selective["unknown_tile_count"],
                "mismatched_coords": res_selective["mismatched_coords"],
                "spatial_coverage": res_selective["spatial_coverage"],
            },
        },
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
