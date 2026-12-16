"""M01-T07: Real C2PA feasibility experiments using c2pa-python 0.39.1 (c2pa-rs 0.92.4) & c2patool 0.29.0.

Generates ephemeral research-only test keys in memory (never committed to git) and executes all 13 scenarios.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import struct
import subprocess
import zlib
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image

OUT_DIR = Path(__file__).resolve().parent
FIX_DIR = OUT_DIR / "fixtures"
FIX_DIR.mkdir(parents=True, exist_ok=True)
C2PATOOL = Path(r"D:\Project\CRYPTOLENS\third-party\c2patool\c2patool\c2patool.exe")


def sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_synthetic_image(path: Path, fmt: str, seed: int = 1, w: int = 160, h: int = 120) -> None:
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w]
    arr = np.zeros((h, w, 3), dtype=np.uint8)
    arr[:, :, 0] = ((x * 255) // max(1, w - 1)).astype(np.uint8)
    arr[:, :, 1] = ((y * 255) // max(1, h - 1)).astype(np.uint8)
    arr[:, :, 2] = rng.integers(60, 140, size=(h, w), dtype=np.uint8)
    img = Image.fromarray(arr, mode="RGB")
    if fmt == "JPEG":
        img.save(path, format="JPEG", quality=92)
    else:
        img.save(path, format="PNG")


def generate_ephemeral_pki():
    """Create research-only Root CA -> Leaf ES256 cert + untrusted rogue cert + expired cert in memory."""
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Research Test CA (NON-PROD)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "cryptolens-research-ca.test"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    def make_leaf(cn: str, signer_key, signer_cert, not_before, not_after, eku=ExtendedKeyUsageOID.EMAIL_PROTECTION):
        lk = ec.generate_private_key(ec.SECP256R1())
        lname = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Research Test Leaf (NON-PROD)"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])
        builder = (
            x509.CertificateBuilder()
            .subject_name(lname)
            .issuer_name(signer_cert.subject)
            .public_key(lk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_cert.public_key()), critical=False)
        )
        cert = builder.sign(signer_key, hashes.SHA256())
        return lk, cert

    leaf_key, leaf_cert = make_leaf("signer.cryptolens.test", ca_key, ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    # Rogue Root CA -> Rogue Leaf (mathematically valid chain, untrusted root anchor)
    rogue_ca_key = ec.generate_private_key(ec.SECP256R1())
    rogue_ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rogue Untrusted CA (NON-PROD)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "rogue-ca.test"),
    ])
    rogue_ca_cert = (
        x509.CertificateBuilder()
        .subject_name(rogue_ca_name)
        .issuer_name(rogue_ca_name)
        .public_key(rogue_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rogue_ca_key.public_key()), critical=False)
        .sign(rogue_ca_key, hashes.SHA256())
    )
    rogue_key, rogue_cert = make_leaf("rogue-untrusted.test", rogue_ca_key, rogue_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    # Invalid cert chain: non-CA intermediate (BasicConstraints ca=False) signing a leaf
    bad_int_key, bad_int_cert = make_leaf("non-ca-intermediate.test", ca_key, ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    bad_leaf_key, bad_leaf_cert = make_leaf("child-of-non-ca.test", bad_int_key, bad_int_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))

    def pem_bytes(c):
        return c.public_bytes(serialization.Encoding.PEM)

    def key_pem(k):
        return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    return {
        "ca_pem": pem_bytes(ca_cert).decode("ascii"),
        "trusted_chain_pem": (pem_bytes(leaf_cert) + pem_bytes(ca_cert)).decode("ascii"),
        "trusted_key_pem": key_pem(leaf_key).decode("ascii"),
        "rogue_chain_pem": (pem_bytes(rogue_cert) + pem_bytes(rogue_ca_cert)).decode("ascii"),
        "rogue_key_pem": key_pem(rogue_key).decode("ascii"),
        "bad_chain_pem": (pem_bytes(bad_leaf_cert) + pem_bytes(bad_int_cert) + pem_bytes(ca_cert)).decode("ascii"),
        "bad_key_pem": key_pem(bad_leaf_key).decode("ascii"),
    }


def make_settings(trust_anchors_pem: str | None, verify_trust: bool = True) -> c2pa.Settings:
    cfg = {
        "version": 1,
        "verify": {
            "verify_after_reading": True,
            "verify_after_sign": False,
            "verify_trust": verify_trust,
            "ocsp_fetch": False,
            "remote_manifest_fetch": False,
        },
    }
    if trust_anchors_pem:
        cfg["trust"] = {
            "user_anchors": trust_anchors_pem,
            "trust_config": "1.3.6.1.5.5.7.3.4",
        }
    return c2pa.Settings.from_dict(cfg)


def sign_asset(src: Path, dst: Path, manifest: dict, chain_pem: str, key_pem: str, parent_src: Path | None = None):
    signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(
        c2pa.C2paSigningAlg.ES256, chain_pem.encode("utf-8"), key_pem.encode("utf-8"), None
    ))
    builder = c2pa.Builder(manifest)
    if parent_src is not None:
        builder.set_intent(c2pa.C2paBuilderIntent.EDIT)
        with parent_src.open("rb") as pf:
            builder.add_ingredient({"title": parent_src.name, "relationship": "parentOf"}, "image/jpeg", pf)
    builder.sign_file(str(src), str(dst), signer)
    signer.close()
    builder.close()


def inspect_with_c2patool(path: Path) -> tuple[int, str]:
    p = subprocess.run([str(C2PATOOL), str(path)], capture_output=True, text=True, timeout=15)
    return p.returncode, (p.stdout or p.stderr).strip()[:400]


def read_with_c2pa(path: Path, settings: c2pa.Settings) -> dict:
    ctx = c2pa.Context(settings)
    try:
        reader = c2pa.Reader(str(path), context=ctx)
        state = str(reader.get_validation_state())
        val_res = reader.get_validation_results()
        data = json.loads(reader.json())
        reader.close()
        return {"ok": True, "validation_state": state, "validation_results": val_res, "active_manifest": data.get("active_manifest")}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def check_bounded_png_header(raw: bytes, max_pixels: int = 24_000_000) -> str:
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return "REJECT_INVALID_PNG_MAGIC"
    chunk_len = struct.unpack(">I", raw[8:12])[0]
    chunk_type = raw[12:16]
    if chunk_type != b"IHDR" or chunk_len != 13:
        return "REJECT_INVALID_IHDR"
    w, h = struct.unpack(">II", raw[16:24])
    if w == 0 or h == 0 or w * h > max_pixels:
        return f"REJECT_PIXEL_BOMB({w}x{h}={w*h}>{max_pixels})"
    return "OK"


def main():
    pki = generate_ephemeral_pki()
    s_trusted = make_settings(pki["ca_pem"], verify_trust=True)
    s_default_no_custom_ca = make_settings(None, verify_trust=True)

    base_jpg = FIX_DIR / "01_unsigned.jpg"
    base_png = FIX_DIR / "02_unsigned.png"
    make_synthetic_image(base_jpg, "JPEG", seed=101)
    make_synthetic_image(base_png, "PNG", seed=102)

    signed_valid = FIX_DIR / "03_signed_research_trusted.jpg"
    sign_asset(base_jpg, signed_valid, {
        "claim_generator_info": [{"name": "CRYPTOLENS-Test", "version": "0.1.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
    }, pki["trusted_chain_pem"], pki["trusted_key_pem"])

    # 05: Modify 1 byte inside JPEG entropy stream after signing
    signed_modified = FIX_DIR / "05_modified_signed.jpg"
    raw = bytearray(signed_valid.read_bytes())
    raw[-25] ^= 0xFF
    signed_modified.write_bytes(bytes(raw))

    # 06: Stripped manifest (re-encoded without JUMBF)
    stripped_jpg = FIX_DIR / "06_stripped_manifest.jpg"
    Image.open(signed_valid).save(stripped_jpg, format="JPEG", quality=92)

    # 07: Malformed manifest (corrupt bytes inside JUMBF box)
    malformed_jpg = FIX_DIR / "07_malformed_manifest.jpg"
    raw_m = bytearray(signed_valid.read_bytes())
    idx = raw_m.find(b"c2pa")
    if idx != -1 and idx + 40 < len(raw_m):
        for i in range(idx + 12, idx + 32):
            raw_m[i] ^= 0xAA
    malformed_jpg.write_bytes(bytes(raw_m))

    # 08: Invalid certificate chain (non-CA intermediate violating RFC 5280)
    bad_chain_jpg = FIX_DIR / "08_invalid_cert_chain.jpg"
    sign_asset(base_jpg, bad_chain_jpg, {
        "claim_generator_info": [{"name": "CRYPTOLENS-Test", "version": "0.1.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
    }, pki["bad_chain_pem"], pki["bad_key_pem"])

    # 09: Valid signature with untrusted self-signed signer
    untrusted_jpg = FIX_DIR / "09_valid_sig_untrusted_signer.jpg"
    sign_asset(base_jpg, untrusted_jpg, {
        "claim_generator_info": [{"name": "CRYPTOLENS-Test", "version": "0.1.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
    }, pki["rogue_chain_pem"], pki["rogue_key_pem"])

    # 10: Declared synthetic-media assertion
    synth_jpg = FIX_DIR / "10_declared_synthetic.jpg"
    sign_asset(base_jpg, synth_jpg, {
        "claim_generator_info": [{"name": "CRYPTOLENS-Test", "version": "0.1.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}}],
    }, pki["trusted_chain_pem"], pki["trusted_key_pem"])

    # 11: Authorized edit history (parentOf ingredient)
    edited_src = FIX_DIR / "11a_cropped_temp.jpg"
    Image.open(signed_valid).crop((10, 10, 150, 110)).save(edited_src, format="JPEG", quality=92)
    edited_signed = FIX_DIR / "11_authorized_edit_history.jpg"
    sign_asset(edited_src, edited_signed, {
        "claim_generator_info": [{"name": "CRYPTOLENS-Test-Editor", "version": "0.1.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [
            {"action": "c2pa.cropped"},
        ]}}],
    }, pki["trusted_chain_pem"], pki["trusted_key_pem"], parent_src=signed_valid)
    edited_src.unlink(missing_ok=True)

    # 13: Oversized/malformed PNG IHDR bomb fixture (tiny 67B file claiming 100000x100000)
    bomb_png = FIX_DIR / "13_ihdr_pixel_bomb.png"
    ihdr_data = struct.pack(">IIBBBBB", 100000, 100000, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    bomb_png.write_bytes(b"\x89PNG\r\n\x1a\n" + ihdr_chunk + iend_chunk)

    cases = [
        ("C2PA-01", "Unsigned JPEG", base_jpg, s_trusted),
        ("C2PA-02", "Unsigned PNG", base_png, s_trusted),
        ("C2PA-03", "Signed asset validated against pinned research CA trust anchor", signed_valid, s_trusted),
        ("C2PA-04", "Same research-signed asset evaluated under default trust store (no custom CA)", signed_valid, s_default_no_custom_ca),
        ("C2PA-05", "Modified signed asset (1-byte entropy flip)", signed_modified, s_trusted),
        ("C2PA-06", "Stripped manifest (re-encoded JPEG)", stripped_jpg, s_trusted),
        ("C2PA-07", "Malformed manifest (corrupted c2pa JUMBF payload)", malformed_jpg, s_trusted),
        ("C2PA-08", "Invalid certificate chain (non-CA intermediate RFC 5280 violation)", bad_chain_jpg, s_trusted),
        ("C2PA-09", "Valid signature with untrusted self-signed cert", untrusted_jpg, s_trusted),
        ("C2PA-10", "Declared synthetic-media assertion (trainedAlgorithmicMedia)", synth_jpg, s_trusted),
        ("C2PA-11", "Authorized edit history (parentOf ingredient crop)", edited_signed, s_trusted),
        ("C2PA-12", "Offline verification (ocsp_fetch=False, no TSA -> revocation unchecked)", signed_valid, s_trusted),
    ]

    report = []
    for cid, desc, fpath, stg in cases:
        c2pa_res = read_with_c2pa(fpath, stg)
        cli_rc, cli_out = inspect_with_c2patool(fpath)
        report.append({
            "case_id": cid,
            "description": desc,
            "file": fpath.name,
            "sha256": sha256_hex(fpath),
            "bytes": fpath.stat().st_size,
            "c2pa_python_result": c2pa_res,
            "c2patool_exit": cli_rc,
            "c2patool_excerpt": cli_out,
        })

    # Add C2PA-13 bounded pre-parse rejection
    bomb_status = check_bounded_png_header(bomb_png.read_bytes())
    cli_rc_b, cli_out_b = inspect_with_c2patool(bomb_png)
    report.append({
        "case_id": "C2PA-13",
        "description": "Oversized IHDR decompression-bomb PNG rejected by bounded parser before decode",
        "file": bomb_png.name,
        "sha256": sha256_hex(bomb_png),
        "bytes": bomb_png.stat().st_size,
        "bounded_precheck": bomb_status,
        "c2patool_exit": cli_rc_b,
        "c2patool_excerpt": cli_out_b,
    })

    (OUT_DIR / "c2pa_feasibility_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    for r in report:
        summary = r.get("bounded_precheck") or r["c2pa_python_result"].get("validation_state") or r["c2pa_python_result"].get("error")
        print(f"{r['case_id']} | {r['file']} | {summary} | c2patool_rc={r['c2patool_exit']}")


if __name__ == "__main__":
    main()
