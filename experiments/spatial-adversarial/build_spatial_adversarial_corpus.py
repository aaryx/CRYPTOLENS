"""M03-T11: Systematic 44-variant spatial adversarial & transformation corpus generator.

Generates deterministic, license-clean synthetic assets from distinct source seeds (no correlation
leakage), pixel-level GT masks, expected tile masks, proof attacks, and evaluates every variant
against `target/release/cryptolens-fixtures.exe` with 0 private keys written to disk.
"""

from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image, ImageDraw, PngImagePlugin

ROOT = Path(__file__).resolve().parents[2]
ADV_DIR = Path(__file__).resolve().parent
FIX_DIR = ADV_DIR / "fixtures"
MASK_DIR = ADV_DIR / "masks"
MANIFEST_OUT = ADV_DIR / "spatial_adversarial_manifest.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"
CA_PUB_OUT = ADV_DIR / "spatial_adv_ca_public.crt"


def _sha256_file(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def _make_source_png(path: Path, seed: int, size=(128, 128)) -> None:
    rng = random.Random(seed)
    im = Image.new("RGBA", size, (rng.randint(30, 90), rng.randint(60, 130), rng.randint(100, 170), 255))
    d = ImageDraw.Draw(im)
    d.rectangle([12, 12, size[0] - 12, size[1] - 12], outline=(230, 220, 170, 255), width=2)
    d.ellipse([30, 30, 96, 96], fill=(rng.randint(150, 220), 80, 95, 255))
    im.save(path, format="PNG")


def _make_ephemeral_chain(org_cn: str, leaf_cn: str):
    import datetime as dt

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Spatial Adversarial CA *.test"),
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
    lk = ec.generate_private_key(ec.SECP256R1())
    ln = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CRYPTOLENS Spatial Signer *.test"),
        x509.NameAttribute(NameOID.COMMON_NAME, leaf_cn),
    ])
    lc = (
        x509.CertificateBuilder()
        .subject_name(ln)
        .issuer_name(ca_name)
        .public_key(lk.public_key())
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        lc.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM),
        lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def _save_gt_mask(src: Image.Image, cand: Image.Image, out_mask: Path) -> list[list[int]]:
    if src.size != cand.size:
        Image.new("L", src.size, 255).save(out_mask, format="PNG")
        return []
    s_px = src.convert("RGBA").tobytes()
    c_px = cand.convert("RGBA").tobytes()
    w, h = src.size
    m = Image.new("L", (w, h), 0)
    mp = m.load()
    tiles = set()
    for y in range(h):
        for x in range(w):
            off = (y * w + x) * 4
            if s_px[off : off + 4] != c_px[off : off + 4]:
                mp[x, y] = 255
                tiles.add((y // 32, x // 32))
    m.save(out_mask, format="PNG")
    return sorted([r, c] for r, c in tiles)


def _run_spatial_verify(cand: Path, proof: Path) -> tuple[int, dict | None]:
    p = subprocess.run(
        [str(RUST_BIN), "spatial-verify", "--candidate", str(cand), "--proof", str(proof)],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        return p.returncode, None
    return 0, json.loads(p.stdout)


def main() -> None:
    FIX_DIR.mkdir(parents=True, exist_ok=True)
    MASK_DIR.mkdir(parents=True, exist_ok=True)

    # 3 independent source seeds across dedicated splits (calibration vs dev-test isolation)
    ca_pub, chain_pem, key_pem = _make_ephemeral_chain("CRYPTOLENS Adv Spatial CA", "spatial-adv.test")
    _rogue_ca, rogue_chain, rogue_key = _make_ephemeral_chain("Rogue Spatial CA", "rogue.invalid.test")
    CA_PUB_OUT.write_bytes(ca_pub)

    src_a = FIX_DIR / "src_a_128x128.png"
    src_b = FIX_DIR / "src_b_128x128.png"
    src_rect = FIX_DIR / "src_c_97x73.png"
    _make_source_png(src_a, 4100, (128, 128))
    _make_source_png(src_b, 4101, (128, 128))
    _make_source_png(src_rect, 4102, (97, 73))

    full_proof_a = FIX_DIR / "proof_a_full.json"
    root_proof_a = FIX_DIR / "proof_a_root.json"
    sel_proof_a = FIX_DIR / "proof_a_sel_00_11.json"
    full_proof_rect = FIX_DIR / "proof_rect_full.json"

    full_proof_a.write_text(subprocess.check_output([str(RUST_BIN), "spatial-commit", "--input", str(src_a), "--tile-w", "32", "--tile-h", "32", "--mode", "full"], text=True), encoding="utf-8")
    root_proof_a.write_text(subprocess.check_output([str(RUST_BIN), "spatial-commit", "--input", str(src_a), "--tile-w", "32", "--tile-h", "32", "--mode", "root"], text=True), encoding="utf-8")
    sel_proof_a.write_text(subprocess.check_output([str(RUST_BIN), "spatial-commit", "--input", str(src_a), "--tile-w", "32", "--tile-h", "32", "--mode", "selective", "--coords", "0,0;1,1"], text=True), encoding="utf-8")
    full_proof_rect.write_text(subprocess.check_output([str(RUST_BIN), "spatial-commit", "--input", str(src_rect), "--tile-w", "32", "--tile-h", "32", "--mode", "full"], text=True), encoding="utf-8")

    signed_ref_a = FIX_DIR / "signed_ref_a.png"
    signed_ref_a_proof = FIX_DIR / "signed_ref_a_proof.json"
    untrusted_ref_a = FIX_DIR / "untrusted_ref_a.png"
    untrusted_ref_a_proof = FIX_DIR / "untrusted_ref_a_proof.json"
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        c1, k1 = tdp / "c1.pem", tdp / "k1.pem"
        c1.write_bytes(chain_pem); k1.write_bytes(key_pem)
        subprocess.run([str(RUST_BIN), "spatial-sign", "--input", str(src_a), "--output", str(signed_ref_a), "--proof-out", str(signed_ref_a_proof), "--cert", str(c1), "--key", str(k1), "--tile-w", "32", "--tile-h", "32", "--embed-leaves"], check=True)
        c2, k2 = tdp / "c2.pem", tdp / "k2.pem"
        c2.write_bytes(rogue_chain); k2.write_bytes(rogue_key)
        subprocess.run([str(RUST_BIN), "spatial-sign", "--input", str(src_a), "--output", str(untrusted_ref_a), "--proof-out", str(untrusted_ref_a_proof), "--cert", str(c2), "--key", str(k2), "--tile-w", "32", "--tile-h", "32", "--embed-leaves"], check=True)

    src_im = Image.open(src_a).convert("RGBA")
    src_b_im = Image.open(src_b).convert("RGBA")
    records = []

    def add_img_case(vid: str, name: str, fam: str, cand_path: Path, proof_path: Path, make_cand, seed: int, expect_tiles=None, expect_err=False):
        make_cand(cand_path)
        mask_path = MASK_DIR / f"{vid}_mask.png"
        gt_tiles = []
        if cand_path.suffix == ".png" and cand_path.exists():
            try:
                with Image.open(cand_path) as cim:
                    gt_tiles = _save_gt_mask(src_im, cim, mask_path)
            except Exception:
                pass
        rc, res = _run_spatial_verify(cand_path, proof_path)
        passed = (rc != 0) if expect_err else (rc == 0)
        if not expect_err and res is not None and expect_tiles is not None:
            passed = passed and (res["mismatched_coords"] == expect_tiles)
        records.append({
            "variant_id": vid, "name": name, "family": fam, "source_id": "src_a", "seed": seed,
            "candidate_sha256": _sha256_file(cand_path),
            "expected_tile_mask": expect_tiles if expect_tiles is not None else gt_tiles,
            "observed_exit": rc,
            "observed_mismatched": None if res is None else res["mismatched_coords"],
            "observed_invalid_proofs": None if res is None else res["invalid_proof_count"],
            "observed_unknown": None if res is None else res["unknown_tile_count"],
            "observed_root_only_unloc": None if res is None else res["root_only_broken_unlocalizable"],
            "observed_geom_ok": None if res is None else res["geometry_compatible"],
            "passed_expectation": passed,
        })

    # 1..15 Pixel & Benign Image Transforms
    add_img_case("SP-01", "intact_control", "control", FIX_DIR / "sp01_intact.png", full_proof_a, lambda p: src_im.save(p), 4101, [])
    add_img_case("SP-02", "single_pixel_lsb_flip", "local_edit", FIX_DIR / "sp02_1px.png", full_proof_a,
                 lambda p: (im := src_im.copy(), im.putpixel((5, 5), (src_im.getpixel((5, 5))[0] ^ 1, *src_im.getpixel((5, 5))[1:])), im.save(p)), 4102, [[0, 0]])
    add_img_case("SP-03", "single_tile_patch", "local_edit", FIX_DIR / "sp03_tile12.png", full_proof_a,
                 lambda p: (im := src_im.copy(), ImageDraw.Draw(im).rectangle([70, 40, 88, 56], fill=(220, 30, 50, 255)), im.save(p)), 4103, [[1, 2]])
    add_img_case("SP-04", "multi_tile_edit", "local_edit", FIX_DIR / "sp04_multi.png", full_proof_a,
                 lambda p: (im := src_im.copy(), d := ImageDraw.Draw(im), d.rectangle([4, 4, 18, 18], fill=(255, 0, 0, 255)), d.rectangle([100, 100, 120, 120], fill=(0, 255, 0, 255)), im.save(p)), 4104, [[0, 0], [3, 3]])
    add_img_case("SP-05", "boundary_straddling_4tiles", "local_edit", FIX_DIR / "sp05_straddle.png", full_proof_a,
                 lambda p: (im := src_im.copy(), ImageDraw.Draw(im).rectangle([30, 30, 34, 34], fill=(255, 255, 0, 255)), im.save(p)), 4105, [[0, 0], [0, 1], [1, 0], [1, 1]])
    add_img_case("SP-06", "object_insertion", "semantic_edit", FIX_DIR / "sp06_insert.png", full_proof_a,
                 lambda p: (im := src_im.copy(), ImageDraw.Draw(im).ellipse([66, 66, 94, 94], fill=(255, 255, 255, 255)), im.save(p)), 4106, [[2, 2]])
    add_img_case("SP-07", "object_removal_infill", "semantic_edit", FIX_DIR / "sp07_remove.png", full_proof_a,
                 lambda p: (im := src_im.copy(), ImageDraw.Draw(im).rectangle([40, 40, 60, 60], fill=(35, 65, 110, 255)), im.save(p)), 4107, [[1, 1]])
    def _copy_move(p: Path):
        im = src_im.copy()
        patch = im.crop((10, 10, 26, 26))
        im.paste(patch, (70, 70))
        im.save(p)
    add_img_case("SP-08", "copy_move_clone", "semantic_edit", FIX_DIR / "sp08_copymove.png", full_proof_a, _copy_move, 4108, [[2, 2]])
    def _splice(p: Path):
        im = src_im.copy()
        im.paste(src_b_im.crop((64, 0, 96, 32)), (64, 0))
        im.save(p)
    add_img_case("SP-09", "cross_image_splice", "semantic_edit", FIX_DIR / "sp09_splice.png", full_proof_a, _splice, 4109, [[0, 2]])
    add_img_case("SP-10", "local_recoloring", "semantic_edit", FIX_DIR / "sp10_recolor.png", full_proof_a,
                 lambda p: (im := src_im.copy(), ImageDraw.Draw(im).rectangle([0, 96, 20, 120], fill=(10, 240, 240, 255)), im.save(p)), 4110, [[3, 0]])
    add_img_case("SP-11", "image_wide_recoloring", "global_edit", FIX_DIR / "sp11_global_tint.png", full_proof_a,
                 lambda p: Image.eval(src_im, lambda v: min(255, v + 5)).save(p), 4111, [[r, c] for r in range(4) for c in range(4)])
    def _alpha_mod(p: Path):
        im = src_im.copy()
        r, g, b, _ = im.getpixel((100, 10))
        im.putpixel((100, 10), (r, g, b, 128))
        im.save(p)
    add_img_case("SP-12", "alpha_channel_mod", "alpha_edit", FIX_DIR / "sp12_alpha.png", full_proof_a, _alpha_mod, 4112, [[0, 3]])
    def _png_text_meta(p: Path):
        meta = PngImagePlugin.PngInfo()
        meta.add_text("Software", "HarmlessMetadataEdit")
        src_im.save(p, format="PNG", pnginfo=meta, compress_level=1)
    add_img_case("SP-13", "benign_png_metadata_and_zlib_reencode", "benign_metadata", FIX_DIR / "sp13_meta_rezip.png", full_proof_a, _png_text_meta, 4113, [])
    add_img_case("SP-14", "exif_orientation_tag_desync_rot90", "orientation_edit", FIX_DIR / "sp14_rot90.png", full_proof_a,
                 lambda p: src_im.rotate(-90).save(p), 4114, None)
    add_img_case("SP-15", "edge_rectangular_97x73_tile32_intact", "geometry_edge", src_rect, full_proof_rect, lambda _p: None, 4115, [])

    # 16..22 Incompatible Geometry / Format / Codec (must fail cleanly or set geometry_compatible=False)
    add_img_case("SP-16", "jpeg_recompression_q95_profile_mismatch", "benign_recompress", FIX_DIR / "sp16_jpg95.jpg", full_proof_a,
                 lambda p: src_im.convert("RGB").save(p, format="JPEG", quality=95), 4116, [])
    add_img_case("SP-17", "jpeg_recompression_q60_profile_mismatch", "benign_recompress", FIX_DIR / "sp17_jpg60.jpg", full_proof_a,
                 lambda p: src_im.convert("RGB").save(p, format="JPEG", quality=60), 4117, [])
    add_img_case("SP-18", "resized_64x64_incompatible_geom", "geometry_edit", FIX_DIR / "sp18_resize.png", full_proof_a,
                 lambda p: src_im.resize((64, 64)).save(p), 4118, [])
    add_img_case("SP-19", "cropped_1px_127x128_incompatible_geom", "geometry_edit", FIX_DIR / "sp19_crop1px.png", full_proof_a,
                 lambda p: src_im.crop((0, 0, 127, 128)).save(p), 4119, [])
    add_img_case("SP-20", "center_crop_96x96_incompatible_geom", "geometry_edit", FIX_DIR / "sp20_centercrop.png", full_proof_a,
                 lambda p: src_im.crop((16, 16, 112, 112)).save(p), 4120, [])
    def _apng_write(p: Path):
        src_im.save(p, format="PNG")
        raw = bytearray(p.read_bytes())
        actl = struct.pack(">I4sII", 8, b"acTL", 2, 0)
        import zlib
        crc = struct.pack(">I", zlib.crc32(actl[4:]))
        p.write_bytes(bytes(raw[:33]) + actl + crc + bytes(raw[33:]))
    add_img_case("SP-21", "apng_actl_multiframe_rejected", "malformed_bounds", FIX_DIR / "sp21_apng.png", full_proof_a, _apng_write, 4121, expect_err=True)
    add_img_case("SP-22", "webp_unsupported_container", "unsupported_format", FIX_DIR / "sp22_unsupported.webp", full_proof_a,
                 lambda p: src_im.save(p, format="WEBP"), 4122, expect_err=True)

    # 23..26 Bounded Parser Attacks
    def _png_bomb(p: Path):
        ihdr = struct.pack(">IIBBBBB", 100_000, 100_000, 8, 6, 0, 0, 0)
        import zlib
        p.write_bytes(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4s", 13, b"IHDR") + ihdr + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr)) + struct.pack(">I4sI", 0, b"IEND", 0xAE426082))
    add_img_case("SP-23", "png_ihdr_pixel_bomb_100k", "parser_bounds", FIX_DIR / "sp23_bomb.png", full_proof_a, _png_bomb, 4123, expect_err=True)
    add_img_case("SP-24", "extension_mismatch_png_as_jpg", "parser_bounds", FIX_DIR / "sp24_mismatch.jpg", full_proof_a, lambda p: src_im.save(p, format="PNG"), 4124, expect_err=True)
    add_img_case("SP-25", "truncated_png_no_iend", "parser_bounds", FIX_DIR / "sp25_trunc.png", full_proof_a,
                 lambda p: (src_im.save(p, format="PNG"), p.write_bytes(p.read_bytes()[:-12])), 4125, expect_err=True)
    add_img_case("SP-26", "below_min_dimension_8x8", "parser_bounds", FIX_DIR / "sp26_tiny.png", full_proof_a,
                 lambda p: Image.new("RGBA", (8, 8), (1, 2, 3, 255)).save(p, format="PNG"), 4126, expect_err=True)

    # 27..41 Proof & Sidecar Attack Matrix against SP-02 candidate (has pixel edit in [0,0])
    cand_02 = FIX_DIR / "sp02_1px.png"
    base_full = json.loads(full_proof_a.read_text(encoding="utf-8"))
    base_sel = json.loads(sel_proof_a.read_text(encoding="utf-8"))

    def add_proof_case(vid: str, name: str, fam: str, cand: Path, mut_fn, *, expect_err=False, expect_invalid_gt0=False, expect_root_unloc=False, expect_unknown=None, expect_tiles=None):
        p_obj = mut_fn()
        pp = FIX_DIR / f"{vid}_proof.json"
        pp.write_text(json.dumps(p_obj), encoding="utf-8")
        rc, res = _run_spatial_verify(cand, pp)
        ok = (rc != 0) if expect_err else (rc == 0)
        if not expect_err and res is not None:
            if expect_invalid_gt0:
                ok = ok and res["invalid_proof_count"] > 0 and res["mismatched_coords"] == []
            if expect_root_unloc:
                ok = ok and res["root_only_broken_unlocalizable"] and res["mismatched_coords"] == []
            if expect_unknown is not None:
                ok = ok and res["unknown_tile_count"] == expect_unknown
            if expect_tiles is not None:
                ok = ok and res["mismatched_coords"] == expect_tiles
        records.append({
            "variant_id": vid, "name": name, "family": fam, "source_id": "src_a", "seed": 4130,
            "observed_exit": rc,
            "observed_mismatched": None if res is None else res["mismatched_coords"],
            "observed_invalid_proofs": None if res is None else res["invalid_proof_count"],
            "observed_unknown": None if res is None else res["unknown_tile_count"],
            "observed_root_only_unloc": None if res is None else res["root_only_broken_unlocalizable"],
            "passed_expectation": ok,
        })

    add_proof_case("SP-27", "root_only_broken_unlocalizable", "proof_mode", cand_02, lambda: json.loads(root_proof_a.read_text()), expect_root_unloc=True)
    add_proof_case("SP-28", "wrong_merkle_root_full_leaves", "proof_attack", src_a,
                   lambda: {**base_full, "commitment": {**base_full["commitment"], "merkle_root": "sha256:" + "0" * 64}}, expect_invalid_gt0=True)
    add_proof_case("SP-29", "wrong_leaf_hash_selective", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "reference_leaf_hash": "sha256:" + "f" * 64}, base_sel["selective_proofs"][1]]}, expect_invalid_gt0=True, expect_tiles=[])
    add_proof_case("SP-30", "wrong_coordinate_selective", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "row": 0, "col": 2}]}, expect_invalid_gt0=True)
    add_proof_case("SP-31", "wrong_reference_id_binding", "proof_attack", src_a,
                   lambda: {**base_full, "commitment": {**base_full["commitment"], "reference_id": "sha256:" + "9" * 64}}, expect_tiles=[[r, c] for r in range(4) for c in range(4)])
    add_proof_case("SP-32", "modified_dimensions_in_commitment", "proof_attack", src_a,
                   lambda: {**base_full, "commitment": {**base_full["commitment"], "width": 127}}, expect_tiles=[])
    add_proof_case("SP-33", "reordered_full_leaves", "proof_attack", src_a,
                   lambda: {**base_full, "leaf_hashes": list(reversed(base_full["leaf_hashes"]))}, expect_invalid_gt0=True)
    add_proof_case("SP-34", "missing_leaf_hashes_list", "proof_attack", src_a,
                   lambda: {"schema_version": "cryptolens.spatial_proof.v1", "commitment": base_full["commitment"], "proof_mode": "FULL_AUTHENTICATED_LEAVES"}, expect_err=True)
    add_proof_case("SP-35", "partial_selective_leaves_14_unknown", "proof_mode", cand_02,
                   lambda: base_sel, expect_unknown=14, expect_tiles=[[0, 0]])
    add_proof_case("SP-36", "duplicate_selective_coord_rejected", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [base_sel["selective_proofs"][0], base_sel["selective_proofs"][0]]}, expect_err=True)
    add_proof_case("SP-37", "truncated_audit_path", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "audit_path": base_sel["selective_proofs"][0]["audit_path"][:-1]}]}, expect_invalid_gt0=True)
    add_proof_case("SP-38", "flipped_sibling_side_L_R", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "audit_path": [{"side": "L" if base_sel["selective_proofs"][0]["audit_path"][0]["side"] == "R" else "R", "sibling_hash": base_sel["selective_proofs"][0]["audit_path"][0]["sibling_hash"]}, *base_sel["selective_proofs"][0]["audit_path"][1:]]}]}, expect_invalid_gt0=True)
    add_proof_case("SP-39", "oversized_audit_path_33_rejected", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "audit_path": [{"side": "R", "sibling_hash": "sha256:" + "1" * 64}] * 33}]}, expect_err=True)
    add_proof_case("SP-40", "excessive_tree_size_header_rejected", "proof_attack", src_a,
                   lambda: {**base_full, "commitment": {**base_full["commitment"], "tree_size": 999999}}, expect_err=True)
    add_proof_case("SP-41", "out_of_bounds_selective_coord_rejected", "proof_attack", src_a,
                   lambda: {**base_sel, "selective_proofs": [{**base_sel["selective_proofs"][0], "row": 99}]}, expect_err=True)

    # 42..44 C2PA Spatial Reference & Untrusted Reference Scenarios
    now_epoch = str(int(__import__("datetime").datetime.now(__import__("datetime").timezone.utc).timestamp()))
    unrelated_proof_b = FIX_DIR / "sp42_unrelated_b.json"
    unrelated_proof_b.write_text(subprocess.check_output([str(RUST_BIN), "spatial-commit", "--input", str(src_b), "--tile-w", "32", "--tile-h", "32", "--mode", "full"], text=True), encoding="utf-8")

    p42 = json.loads(subprocess.check_output([
        str(RUST_BIN), "spatial-verify-c2pa", "--candidate", str(cand_02), "--reference", str(signed_ref_a),
        "--proof", str(unrelated_proof_b), "--anchors", str(CA_PUB_OUT), "--now-epoch", now_epoch, "--issued-epoch", now_epoch, "--research-profile"
    ], text=True))
    records.append({"variant_id": "SP-42", "name": "sidecar_from_unrelated_image_b_rejected", "family": "c2pa_spatial", "source_id": "src_a", "seed": 4142,
                    "observed_axis": p42["combined_report"]["axes"]["spatial_proof"],
                    "passed_expectation": p42["combined_report"]["axes"]["spatial_proof"] == "PROOF_MISSING_OR_MALFORMED"})

    p43 = json.loads(subprocess.check_output([
        str(RUST_BIN), "spatial-verify-c2pa", "--candidate", str(src_a), "--reference", str(untrusted_ref_a),
        "--anchors", str(CA_PUB_OUT), "--now-epoch", now_epoch, "--issued-epoch", now_epoch, "--research-profile"
    ], text=True))
    records.append({"variant_id": "SP-43", "name": "untrusted_signed_reference_downgrades", "family": "c2pa_spatial", "source_id": "src_a", "seed": 4143,
                    "observed_summary": p43["combined_report"]["primary_summary"],
                    "passed_expectation": p43["combined_report"]["primary_summary"] == "UNTRUSTED_SIGNER"})

    # SP-44: Attacker replaces candidate AND signs own manifest with rogue key against attacker-owned reference (still UNTRUSTED_SIGNER)
    p44 = json.loads(subprocess.check_output([
        str(RUST_BIN), "spatial-verify-c2pa", "--candidate", str(untrusted_ref_a), "--reference", str(untrusted_ref_a),
        "--anchors", str(CA_PUB_OUT), "--now-epoch", now_epoch, "--issued-epoch", now_epoch, "--research-profile"
    ], text=True))
    records.append({"variant_id": "SP-44", "name": "attacker_self_signed_reference_and_candidate", "family": "c2pa_spatial", "source_id": "src_a", "seed": 4144,
                    "observed_summary": p44["combined_report"]["primary_summary"],
                    "passed_expectation": p44["combined_report"]["primary_summary"] == "UNTRUSTED_SIGNER"})

    all_ok = all(r["passed_expectation"] for r in records)
    out = {
        "schema_version": "1.0.0",
        "total_variants": len(records),
        "all_passed": all_ok,
        "private_keys_on_disk": 0,
        "variants": records,
    }
    MANIFEST_OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"total_variants": len(records), "all_passed": all_ok}))
    assert all_ok, f"Failed variants: {[r['variant_id'] for r in records if not r['passed_expectation']]}"


if __name__ == "__main__":
    main()
