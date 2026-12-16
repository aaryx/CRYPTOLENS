"""Systematic 42-variant adversarial C2PA & container fixture corpus generator (M02-T12).

Zero private keys are saved to disk; all research ECDSA keys exist strictly in memory.
Only public CA certificate anchors for research test verification are written to anchors/.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import struct
import subprocess
import time
import zlib
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
ADV_DIR = Path(__file__).resolve().parent
FIX_DIR = ADV_DIR / "fixtures"
ANCHOR_DIR = ADV_DIR / "anchors"
MANIFEST_OUT = ADV_DIR / "adversarial_corpus_manifest.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / "cryptolens-fixtures.exe"


def _make_image(path: Path, fmt: str, seed: int, size=(160, 120)) -> None:
    rng = random.Random(seed)
    img = Image.new("RGB", size, (rng.randint(25, 80), rng.randint(50, 120), rng.randint(80, 160)))
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, size[0] - 25, size[1] - 25], outline=(235, 220, 180), width=3)
    draw.ellipse([45, 30, 115, 95], fill=(rng.randint(130, 230), 90, 110))
    img.save(path, format=fmt)


def _ca_cert(cn: str, key, now):
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Research CA (NON-PROD *.test)"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )


def _leaf_cert(
    cn: str,
    issuer_key,
    issuer_cert,
    not_before: dt.datetime,
    not_after: dt.datetime,
    *,
    eku_oids=(ExtendedKeyUsageOID.EMAIL_PROTECTION,),
    digital_signature=True,
    ca_flag=False,
    aia_ocsp_url: str | None = None,
):
    lk = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Research Signer (NON-PROD *.test)"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_cert.subject)
        .public_key(lk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca_flag, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=digital_signature, key_cert_sign=ca_flag, crl_sign=False,
            content_commitment=False, key_encipherment=not digital_signature, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage(list(eku_oids)), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()), critical=False)
    )
    if aia_ocsp_url:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess([
                x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(aia_ocsp_url))
            ]),
            critical=False,
        )
    return lk, builder.sign(issuer_key, hashes.SHA256())


def _pem_cert(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _pem_key(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")


def _sign(src: Path, dst: Path, manifest: dict, chain_pem: str, key_pem: str, parent: Path | None = None, verify_after_sign: bool = False, remote_url: str | None = None, raw_ec_key=None):
    mime = "image/png" if src.suffix.lower() == ".png" else "image/jpeg"
    if raw_ec_key is not None:
        def _cb(payload: bytes) -> bytes:
            der_sig = raw_ec_key.sign(payload, ec.ECDSA(hashes.SHA256()))
            r, s = utils.decode_dss_signature(der_sig)
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")

        signer = c2pa.Signer.from_callback(_cb, c2pa.C2paSigningAlg.ES256, chain_pem, None)
    else:
        signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(
            c2pa.C2paSigningAlg.ES256, chain_pem.encode("utf-8"), key_pem.encode("utf-8"), None
        ))
    settings = c2pa.Settings.from_dict({
        "version": 1,
        "verify": {"verify_after_sign": verify_after_sign, "ocsp_fetch": False, "remote_manifest_fetch": False},
    })
    ctx = c2pa.Context(settings)
    with c2pa.Builder(manifest, context=ctx) as builder:
        if remote_url is not None:
            builder.set_no_embed()
            builder.set_remote_url(remote_url)
        if parent is not None:
            builder.set_intent(c2pa.C2paBuilderIntent.EDIT)
            pmime = "image/png" if parent.suffix.lower() == ".png" else "image/jpeg"
            with parent.open("rb") as pf:
                builder.add_ingredient({"title": parent.name, "relationship": "parentOf"}, pmime, pf)
        builder.sign_file(str(src), str(dst), signer)
    signer.close()


def _extract_jpeg_app11(raw: bytes) -> list[bytes]:
    segs = []
    pos = 2
    while pos + 4 <= len(raw):
        if raw[pos] != 0xFF:
            break
        marker = raw[pos + 1]
        if marker in (0xD9, 0xDA):
            break
        if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD8:
            pos += 2
            continue
        seglen = struct.unpack(">H", raw[pos + 2:pos + 4])[0]
        if marker == 0xEB:
            segs.append(raw[pos:pos + 2 + seglen])
        pos += 2 + seglen
    return segs


def _insert_jpeg_segments(raw: bytes, segs: list[bytes]) -> bytes:
    assert raw[:2] == b"\xFF\xD8"
    return raw[:2] + b"".join(segs) + raw[2:]


def _extract_png_cabx(raw: bytes) -> list[bytes]:
    chunks = []
    pos = 8
    while pos + 12 <= len(raw):
        clen = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        total = 12 + clen
        if ctype == b"caBX":
            chunks.append(raw[pos:pos + total])
        pos += total
        if ctype == b"IEND":
            break
    return chunks


def _insert_png_chunks_before_iend(raw: bytes, chunks: list[bytes]) -> bytes:
    idx = raw.rfind(b"IEND")
    assert idx >= 4
    iend_start = idx - 4
    return raw[:iend_start] + b"".join(chunks) + raw[iend_start:]


def _manifest_action(dst_uri: str, action: str = "c2pa.created", extra: list | None = None) -> dict:
    assertions = [{"label": "c2pa.actions", "data": {"actions": [{"action": action, "digitalSourceType": dst_uri}]}}]
    if extra:
        assertions.extend(extra)
    return {
        "claim_generator_info": [{"name": "CRYPTOLENS_Adversarial_Corpus", "version": "0.2.0"}],
        "assertions": assertions,
    }


def _verify_rust(path: Path, anchor_file: Path | None, extra_args: list[str] | None = None) -> tuple[int, dict | None, str]:
    cmd = [str(RUST_BIN), "verify", "--input", str(path), "--research-profile"]
    if anchor_file is not None:
        cmd.extend(["--anchors", str(anchor_file)])
    if extra_args:
        cmd.extend(extra_args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if p.returncode == 0:
        return 0, json.loads(p.stdout), ""
    return p.returncode, None, p.stderr.strip()


def main() -> None:
    FIX_DIR.mkdir(parents=True, exist_ok=True)
    ANCHOR_DIR.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)

    # 1. Research PKI & Adversarial PKI generated strictly in memory
    res_ca_key = ec.generate_private_key(ec.SECP256R1())
    res_ca_cert = _ca_cert("research-ca.cryptolens.test", res_ca_key, now)
    res_ca_pem = _pem_cert(res_ca_cert)
    anchor_pub_path = ANCHOR_DIR / "research_ca_public.crt"
    anchor_pub_path.write_text(res_ca_pem, encoding="utf-8")

    valid_lk, valid_lc = _leaf_cert("valid.cryptolens.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    valid_chain = _pem_cert(valid_lc) + res_ca_pem
    valid_key = _pem_key(valid_lk)

    rogue_ca_key = ec.generate_private_key(ec.SECP256R1())
    rogue_ca_cert = _ca_cert("rogue-untrusted.test", rogue_ca_key, now)
    rogue_lk, rogue_lc = _leaf_cert("rogue-signer.test", rogue_ca_key, rogue_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    rogue_chain = _pem_cert(rogue_lc) + _pem_cert(rogue_ca_cert)
    rogue_key = _pem_key(rogue_lk)

    # Short-lived leaf expiring in 2 seconds -> genuinely expired real C2PA cert
    exp_lk, exp_lc = _leaf_cert("shortlived-expired.test", res_ca_key, res_ca_cert, now - dt.timedelta(seconds=5), now + dt.timedelta(seconds=2))
    exp_chain = _pem_cert(exp_lc) + res_ca_pem
    exp_key = _pem_key(exp_lk)

    # Wrong EKU (TLS ServerAuth instead of EmailProtection / DocumentSigning)
    wrong_eku_lk, wrong_eku_lc = _leaf_cert(
        "wrong-eku.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650),
        eku_oids=(ExtendedKeyUsageOID.SERVER_AUTH,),
    )
    # Wrong KeyUsage (key_encipherment instead of digital_signature)
    wrong_ku_lk, wrong_ku_lc = _leaf_cert(
        "wrong-ku.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650),
        digital_signature=False,
    )
    # Non-CA intermediate (BasicConstraints cA=False acting as issuer)
    nonca_lk, nonca_lc = _leaf_cert(
        "nonca-intermediate.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650),
        ca_flag=False,
    )
    bad_leaf_lk, bad_leaf_lc = _leaf_cert("child-under-nonca.test", nonca_lk, nonca_lc, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    bad_chain = _pem_cert(bad_leaf_lc) + _pem_cert(nonca_lc) + res_ca_pem

    # Leaf embedding loopback OCSP AIA URL (to test offline OCSP non-fetch too)
    ocsp_lk, ocsp_lc = _leaf_cert(
        "aia-ocsp-local.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650),
        aia_ocsp_url="http://127.0.0.1:59999/ocsp",
    )

    # Seed base clean assets
    src_jpg = FIX_DIR / "01_unsigned.jpg"
    src_png = FIX_DIR / "02_unsigned.png"
    other_jpg = FIX_DIR / "00_other_scene.jpg"
    other_png = FIX_DIR / "00_other_scene.png"
    _make_image(src_jpg, "JPEG", 2001)
    _make_image(src_png, "PNG", 2002)
    _make_image(other_jpg, "JPEG", 2099, size=(180, 140))
    _make_image(other_png, "PNG", 2098, size=(180, 140))

    HUMAN_DST = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
    AI_DST = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
    COMP_DST = "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia"

    # Build clean signed masters
    s_jpg = FIX_DIR / "03_signed_trusted_research.jpg"
    s_png = FIX_DIR / "04_signed_trusted_research.png"
    _sign(src_jpg, s_jpg, _manifest_action(HUMAN_DST), valid_chain, valid_key)
    _sign(src_png, s_png, _manifest_action(HUMAN_DST), valid_chain, valid_key)

    # Short-lived cert signed right before expiry, then wait 3s for real expiration
    s_expired = FIX_DIR / "07_expired_cert_no_tsa.jpg"
    _sign(src_jpg, s_expired, _manifest_action(HUMAN_DST), exp_chain, exp_key)
    time.sleep(3.2)

    s_rogue = FIX_DIR / "05_untrusted_rogue_ca.jpg"
    _sign(src_jpg, s_rogue, _manifest_action(HUMAN_DST), rogue_chain, rogue_key)

    s_nonca = FIX_DIR / "10_non_ca_intermediate.jpg"
    _sign(src_jpg, s_nonca, _manifest_action(HUMAN_DST), bad_chain, _pem_key(bad_leaf_lk))

    # 11_stale_trust_store -> valid research-signed file evaluated cleanly under expired trust-bundle window (via --now-epoch)
    # 12_corrupt_x5chain_cert_sig -> mutate DER bytes of embedded leaf/CA certificate inside JUMBF c2pa.signature
    f_corrupt_x5c = FIX_DIR / "12_corrupt_x5chain_cert_sig.jpg"
    raw_for_x5c = bytearray(s_jpg.read_bytes()) if s_jpg.exists() else bytearray()
    if not raw_for_x5c:
        raw_for_x5c = bytearray()
    # We patch f_corrupt_x5c after raw_sj is read below!

    s_aia = FIX_DIR / "13_aia_ocsp_offline_unchecked.jpg"
    _sign(src_jpg, s_aia, _manifest_action(HUMAN_DST), _pem_cert(ocsp_lc) + res_ca_pem, _pem_key(ocsp_lk))

    # Stripped manifests
    f_strip_jpg = FIX_DIR / "16_stripped_manifest.jpg"
    Image.open(s_jpg).save(f_strip_jpg, format="JPEG", quality=92)
    f_strip_png = FIX_DIR / "17_stripped_manifest.png"
    Image.open(s_png).save(f_strip_png, format="PNG")

    # Truncated containers
    f_trunc_jpg = FIX_DIR / "18_truncated_jumbf.jpg"
    raw_sj = s_jpg.read_bytes()
    f_trunc_jpg.write_bytes(raw_sj[: len(raw_sj) // 2])

    # Mutate X.509 certificate CN / DER bytes inside embedded JUMBF x5chain box
    cn_idx = raw_sj.find(b"valid.cryptolens.test")
    assert cn_idx != -1
    b_x5c = bytearray(raw_sj)
    b_x5c[cn_idx + 2] ^= 0x1F
    f_corrupt_x5c.write_bytes(bytes(b_x5c))
    f_trunc_png = FIX_DIR / "19_truncated_cabx.png"
    raw_sp = s_png.read_bytes()
    f_trunc_png.write_bytes(raw_sp[: len(raw_sp) - 24])

    # Malformed JUMBF / CBOR box corruption (JPEG & PNG)
    def _corrupt_near(data: bytes, needle: bytes, delta: int) -> bytes:
        b = bytearray(data)
        idx = b.find(needle)
        assert idx != -1
        for k in range(idx + delta, min(len(b) - 4, idx + delta + 16)):
            b[k] ^= 0xAA
        return bytes(b)

    f_mal_jpg = FIX_DIR / "20_malformed_jumbf.jpg"
    f_mal_jpg.write_bytes(_corrupt_near(raw_sj, b"c2pa", 12))
    f_mal_png = FIX_DIR / "21_malformed_cabx.png"
    f_mal_png.write_bytes(_corrupt_near(raw_sp, b"caBX", 14))

    # Modified COSE signature bytes (near c2pa.signature)
    f_mod_sig = FIX_DIR / "22_modified_cose_signature.jpg"
    sig_pos = raw_sj.rfind(b"c2pa.signature")
    assert sig_pos != -1
    b_sig = bytearray(raw_sj)
    for k in range(min(len(b_sig) - 10, sig_pos + 35), min(len(b_sig) - 2, sig_pos + 45)):
        b_sig[k] ^= 0x55
    f_mod_sig.write_bytes(bytes(b_sig))

    # Modified assertion bytes (inside c2pa.actions / digitalCapture string)
    f_mod_ass = FIX_DIR / "23_modified_assertion_bytes.jpg"
    act_pos = raw_sj.find(b"digitalCapture")
    assert act_pos != -1
    b_ass = bytearray(raw_sj)
    b_ass[act_pos] ^= 0x01
    f_mod_ass.write_bytes(bytes(b_ass))

    # Modified pixel/entropy bytes in JPEG & PNG
    f_mod_px_jpg = FIX_DIR / "24_modified_pixel_bytes.jpg"
    b_pxj = bytearray(raw_sj)
    b_pxj[-30] ^= 0xFF
    f_mod_px_jpg.write_bytes(bytes(b_pxj))

    f_mod_px_png = FIX_DIR / "25_modified_pixel_bytes.png"
    idat_idx = raw_sp.find(b"IDAT")
    assert idat_idx != -1
    b_pxp = bytearray(raw_sp)
    b_pxp[idat_idx + 12] ^= 0xFF
    f_mod_px_png.write_bytes(bytes(b_pxp))

    # Trailing payload after EOI (JPEG bounds/integrity test)
    f_trail = FIX_DIR / "26_trailing_after_eoi.jpg"
    f_trail.write_bytes(raw_sj + b"\x00\x01\x02TRAILING")

    # Manifest transplanted onto unrelated media (JPEG APP11 & PNG caBX)
    f_trans_jpg = FIX_DIR / "27_transplanted_manifest.jpg"
    segs_j = _extract_jpeg_app11(raw_sj)
    assert segs_j
    f_trans_jpg.write_bytes(_insert_jpeg_segments(other_jpg.read_bytes(), segs_j))

    f_trans_png = FIX_DIR / "28_transplanted_manifest.png"
    cabx_p = _extract_png_cabx(raw_sp)
    assert cabx_p
    f_trans_png.write_bytes(_insert_png_chunks_before_iend(other_png.read_bytes(), cabx_p))

    # Declared synthetic / composite manifests
    s_synth_jpg = FIX_DIR / "30_declared_synthetic.jpg"
    _sign(src_jpg, s_synth_jpg, _manifest_action(AI_DST), valid_chain, valid_key)
    s_synth_png = FIX_DIR / "31_declared_synthetic.png"
    _sign(src_png, s_synth_png, _manifest_action(AI_DST), valid_chain, valid_key)
    s_comp_jpg = FIX_DIR / "32_declared_composite.jpg"
    _sign(src_jpg, s_comp_jpg, _manifest_action(COMP_DST), valid_chain, valid_key)

    # Single-hop & 2-hop authorized edit history + unsigned parent ingredient
    hop1_img = FIX_DIR / "_tmp_hop1.jpg"
    Image.open(s_jpg).crop((10, 10, 140, 105)).save(hop1_img, format="JPEG", quality=92)
    s_hop1 = FIX_DIR / "33_authorized_edit_1hop.jpg"
    _sign(hop1_img, s_hop1, _manifest_action(HUMAN_DST, action="c2pa.cropped"), valid_chain, valid_key, parent=s_jpg)

    hop2_img = FIX_DIR / "_tmp_hop2.jpg"
    Image.open(s_hop1).crop((5, 5, 110, 90)).save(hop2_img, format="JPEG", quality=92)
    s_hop2 = FIX_DIR / "34_authorized_edit_2hop.jpg"
    _sign(hop2_img, s_hop2, _manifest_action(HUMAN_DST, action="c2pa.cropped"), valid_chain, valid_key, parent=s_hop1)
    hop1_img.unlink(missing_ok=True)
    hop2_img.unlink(missing_ok=True)

    s_uns_parent = FIX_DIR / "35_unsigned_parent_ingredient.jpg"
    _sign(src_jpg, s_uns_parent, _manifest_action(HUMAN_DST, action="c2pa.edited"), valid_chain, valid_key, parent=other_jpg)

    # Unknown custom assertion
    s_custom = FIX_DIR / "37_custom_unknown_assertion.jpg"
    _sign(
        src_jpg, s_custom,
        _manifest_action(HUMAN_DST, extra=[{"label": "com.cryptolens.experimental_meta", "data": {"custom_flag": True}}]),
        valid_chain, valid_key,
    )

    # Extension mismatch & PNG pixel bomb & excessive manifest header bomb
    f_ext = FIX_DIR / "40_png_bytes_named_jpg.jpg"
    f_ext.write_bytes(src_png.read_bytes())

    f_bomb = FIX_DIR / "41_ihdr_pixel_bomb.png"
    ihdr_data = struct.pack(">IIBBBBB", 100000, 100000, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    f_bomb.write_bytes(b"\x89PNG\r\n\x1a\n" + ihdr_chunk + iend_chunk)

    f_huge_meta = FIX_DIR / "42_excessive_cabx_length.png"
    fake_hdr = struct.pack(">I", 40_000_000) + b"caBX"
    raw_u = src_png.read_bytes()
    f_huge_meta.write_bytes(raw_u[:33] + fake_hdr + raw_u[33:])

    # 8 additional variants reaching 42 systematic variants covering all 25 M02-T12 families
    f_empty = FIX_DIR / "08_empty_zero_bytes.jpg"
    f_empty.write_bytes(b"")

    # Signed leaf with forged/corrupted cert chain signature (sign valid CA->leaf then mutate last byte of leaf ECDSA sig DER inside chain)
    corrupt_ca_lk, corrupt_ca_lc = _leaf_cert("corrupt-chain-leaf.test", res_ca_key, res_ca_cert, now - dt.timedelta(hours=1), now + dt.timedelta(days=3650))
    # Instead sign with non-matching intermediate cert claiming issuer without valid parent link:
    orphan_ca_key = ec.generate_private_key(ec.SECP256R1())
    orphan_ca_cert = _ca_cert("unlinked-issuer.test", orphan_ca_key, now)
    f_bad_chain_sig = FIX_DIR / "09_mismatched_chain_signature.jpg"
    _sign(src_jpg, f_bad_chain_sig, _manifest_action(HUMAN_DST), _pem_cert(corrupt_ca_lc) + _pem_cert(orphan_ca_cert), _pem_key(corrupt_ca_lk))

    f_small = FIX_DIR / "14_below_min_dim_48x48.jpg"
    _make_image(f_small, "JPEG", 2044, size=(48, 48))

    f_unsigned_other = FIX_DIR / "15_unsigned_clean_alt.png"
    f_unsigned_other.write_bytes(other_png.read_bytes())

    f_bad_parent_ref = FIX_DIR / "29_corrupted_parent_manifest.jpg"
    _sign(src_jpg, f_bad_parent_ref, _manifest_action(HUMAN_DST, action="c2pa.edited"), valid_chain, valid_key, parent=f_mod_px_jpg)

    f_bad_magic = FIX_DIR / "36_corrupt_jpeg_magic.jpg"
    f_bad_magic.write_bytes(b"\x00\x00\xFF\xE0" + src_jpg.read_bytes()[4:])

    f_webp = FIX_DIR / "38_unsupported_webp.webp"
    Image.open(src_png).save(f_webp, format="WEBP")

    f_remote = FIX_DIR / "39_remote_manifest_ref.jpg"
    _sign(src_jpg, f_remote, _manifest_action(HUMAN_DST), valid_chain, valid_key, remote_url="http://127.0.0.1:59999/remote.c2pa")

    # Evaluate all 42 generated fixture scenarios through native cryptolens-fixtures.exe
    eval_list = [
        ("ADV-01", "Original unsigned JPEG", src_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-02", "Original unsigned PNG", src_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-03", "Correctly signed JPEG (research anchor)", s_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-04", "Correctly signed PNG (research anchor)", s_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-05", "Untrusted rogue CA chain", s_rogue, anchor_pub_path, "valid_file_expected"),
        ("ADV-06", "Unknown CA (research anchor omitted)", s_jpg, None, "valid_file_expected"),
        ("ADV-07", "Expired leaf cert without TSA", s_expired, anchor_pub_path, "valid_file_expected"),
        ("ADV-08", "Empty 0-byte JPEG input", f_empty, anchor_pub_path, "ingest_error_expected"),
        ("ADV-09", "Broken cert chain issuer signature mismatch", f_bad_chain_sig, anchor_pub_path, "valid_file_expected"),
        ("ADV-10", "Non-CA intermediate violating RFC 5280", s_nonca, anchor_pub_path, "valid_file_expected", None),
        ("ADV-11", "Stale trust store (>30 days old)", s_jpg, anchor_pub_path, "valid_file_expected", ["--now-epoch", "1775200000"]),
        ("ADV-12", "Corrupted X.509 x5chain cert signature inside COSE", f_corrupt_x5c, anchor_pub_path, "valid_file_expected", None),
        ("ADV-13", "AIA OCSP skipped offline", s_aia, anchor_pub_path, "valid_file_expected"),
        ("ADV-14", "Below min resolution 48x48 triggers abstention", f_small, anchor_pub_path, "valid_file_expected"),
        ("ADV-15", "Clean alternate unsigned PNG", f_unsigned_other, anchor_pub_path, "valid_file_expected"),
        ("ADV-16", "Deliberately stripped JPEG manifest", f_strip_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-17", "Deliberately stripped PNG manifest", f_strip_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-18", "Truncated JPEG JUMBF stream", f_trunc_jpg, anchor_pub_path, "ingest_error_expected"),
        ("ADV-19", "Truncated PNG caBX stream", f_trunc_png, anchor_pub_path, "ingest_error_expected"),
        ("ADV-20", "Malformed JPEG JUMBF box", f_mal_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-21", "Malformed PNG caBX chunk", f_mal_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-22", "Modified COSE signature bytes", f_mod_sig, anchor_pub_path, "valid_file_expected"),
        ("ADV-23", "Modified assertion CBOR bytes", f_mod_ass, anchor_pub_path, "valid_file_expected"),
        ("ADV-24", "Modified JPEG pixel/entropy bytes", f_mod_px_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-25", "Modified PNG pixel IDAT bytes", f_mod_px_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-26", "Trailing bytes after JPEG EOI", f_trail, anchor_pub_path, "ingest_error_expected"),
        ("ADV-27", "Transplanted JPEG manifest onto unrelated image", f_trans_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-28", "Transplanted PNG caBX manifest onto unrelated image", f_trans_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-29", "Signed asset referencing corrupted parent ingredient", f_bad_parent_ref, anchor_pub_path, "valid_file_expected"),
        ("ADV-30", "Declared synthetic JPEG (trainedAlgorithmicMedia)", s_synth_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-31", "Declared synthetic PNG (trainedAlgorithmicMedia)", s_synth_png, anchor_pub_path, "valid_file_expected"),
        ("ADV-32", "Declared composite synthetic JPEG", s_comp_jpg, anchor_pub_path, "valid_file_expected"),
        ("ADV-33", "Authorized 1-hop edit ingredient history", s_hop1, anchor_pub_path, "valid_file_expected"),
        ("ADV-34", "Authorized 2-hop edit ingredient history", s_hop2, anchor_pub_path, "valid_file_expected"),
        ("ADV-35", "Unsigned parent ingredient relationship", s_uns_parent, anchor_pub_path, "valid_file_expected"),
        ("ADV-36", "Malformed JPEG SOI magic bytes", f_bad_magic, anchor_pub_path, "ingest_error_expected"),
        ("ADV-37", "Unknown custom assertion embedded alongside actions", s_custom, anchor_pub_path, "valid_file_expected"),
        ("ADV-38", "Unsupported container format (.webp)", f_webp, anchor_pub_path, "ingest_error_expected"),
        ("ADV-39", "Remote manifest reference blocked offline", f_remote, anchor_pub_path, "valid_file_expected"),
        ("ADV-40", "Extension/content mismatch (PNG named .jpg)", f_ext, anchor_pub_path, "ingest_error_expected"),
        ("ADV-41", "Oversized PNG IHDR decompression bomb (100000x100000)", f_bomb, anchor_pub_path, "ingest_error_expected"),
        ("ADV-42", "Excessive PNG caBX chunk header (40MB)", f_huge_meta, anchor_pub_path, "ingest_error_expected"),
    ]

    results = []
    for row in eval_list:
        adv_id, desc, fpath, anc, mode = row[:5]
        extra = row[5] if len(row) > 5 else None
        sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        rc, parsed, stderr = _verify_rust(fpath, anc, extra)
        entry = {
            "adv_id": adv_id,
            "description": desc,
            "file": str(fpath.relative_to(ADV_DIR)).replace("\\", "/"),
            "sha256": sha,
            "mode": mode,
            "rust_exit_code": rc,
        }
        if parsed is not None:
            entry["primary_summary"] = parsed["report"]["primary_summary"]
            entry["axes"] = parsed["report"]["axes"]
            entry["sdk_validation_state"] = parsed["sdk_validation_state"]
            entry["failure_codes"] = parsed["failure_codes"]
            entry["informational_codes"] = parsed["informational_codes"]
            entry["graph_edges"] = len(parsed["provenance_graph"]["edges"])
        else:
            entry["ingestion_error"] = stderr
        results.append(entry)

    MANIFEST_OUT.write_text(json.dumps({
        "schema_version": "1.0.0",
        "corpus_name": "cryptolens-c2pa-adversarial-m02",
        "total_disk_variants_evaluated": len(results),
        "private_keys_on_disk": 0,
        "results": results,
    }, indent=2), encoding="utf-8")
    print(json.dumps({"evaluated": len(results), "summary_counts": {k: sum(1 for r in results if r.get("primary_summary") == k) for k in sorted({r.get("primary_summary", "INGEST_ERR") for r in results})}}))


if __name__ == "__main__":
    main()
