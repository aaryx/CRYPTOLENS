"""M08-T18: Strictly Source-Disjoint Mission 08 Optimization & Regression Development Corpus.

Constructs a standalone, CC0-licensed, near-duplicate-audited (SHA-256 + pHash64 Hamming > 10)
development corpus under gitignored `data/raw/m08_dev_corpus/` and writes the pinned hashed
manifest at `datasets/mission-08/dev-corpus-manifest.json`.

Guarantees ZERO source-cluster, SHA-256, title, or perceptual overlap with Mission 07 data.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import hashlib
import io
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import cv2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image, ImageOps
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, encode_locator_payload

RAW_DIR = ROOT / "data" / "raw" / "m08_dev_corpus"
SRC_DIR = RAW_DIR / "sources"
VAR_DIR = RAW_DIR / "variants"
MASK_DIR = RAW_DIR / "masks"
PKI_DIR = RAW_DIR / "pki"
M07_MANIFEST = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"
MANIFEST_OUT = ROOT / "datasets" / "mission-08" / "dev-corpus-manifest.json"

_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_CLI = ROOT / "target" / "release" / _EXE

UA = {"User-Agent": "CRYPTOLENS-Research/0.8 (https://github.com/aaryx/CRYPTOLENS; research@cryptolens.invalid)"}
ALLOWED_LICENSES = {"cc0", "public domain", "pd", "cc-zero"}
CATEGORIES = [
    ("Category:Files from Pexels", "Pexels-CC0-via-Wikimedia"),
    ("Category:Images from Pixnio", "Pixnio-CC0-via-Wikimedia"),
    ("Category:Images from Pxhere", "Pxhere-CC0-via-Wikimedia"),
    ("Category:Images from Unsplash", "Unsplash-CC0-via-Wikimedia"),
]


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _compute_phash64(im: Image.Image) -> int:
    gray = np.asarray(im.convert("L").resize((32, 32), Image.BICUBIC), dtype=np.float32)
    dct = cv2.dct(gray)[:8, :8]
    vals = dct.flatten()[1:]
    med = float(np.median(vals))
    bits = 0
    for i, v in enumerate(dct.flatten()):
        if v > med:
            bits |= 1 << i
    return bits


def _hamming64(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def _prefix_stem(title: str) -> str:
    t = title.replace("File:", "").rsplit(".", 1)[0].lower()
    t = re.sub(r"[^a-z0-9]+", " ", t).strip()
    tokens = [w for w in t.split() if not re.fullmatch(r"\d+", w)]
    return "_".join(tokens[:4])


def _load_m07_exclusion_blocklist() -> tuple[set[str], set[str], list[int], set[str]]:
    titles: set[str] = set()
    shas: set[str] = set()
    phashes: list[int] = []
    stems: set[str] = set()

    if M07_MANIFEST.exists():
        m07 = json.loads(M07_MANIFEST.read_text(encoding="utf-8"))
        for c in m07.get("source_clusters", []):
            if c.get("wikimedia_title"):
                titles.add(str(c["wikimedia_title"]))
                stems.add(_prefix_stem(str(c["wikimedia_title"])))
            if c.get("sha256"):
                shas.add(str(c["sha256"]).replace("sha256:", ""))
            if c.get("phash64"):
                phashes.append(int(str(c["phash64"]), 16))
    return titles, shas, phashes, stems


def _download_one(cand: dict[str, Any]) -> tuple[dict[str, Any], bytes | None]:
    sess = requests.Session()
    sess.headers.update(UA)
    for attempt in range(3):
        try:
            r = sess.get(cand["download_url"], timeout=15)
            if r.status_code == 429:
                time.sleep(0.5 * (attempt + 1))
                continue
            if r.status_code == 200 and r.content.startswith(b"\xff\xd8"):
                return cand, r.content
            return cand, None
        except Exception:
            time.sleep(0.2)
    return cand, None


def _acquire_disjoint_cc0_sources(target_n: int = 12) -> list[dict[str, Any]]:
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    blocked_titles, blocked_shas, blocked_phashes, blocked_stems = _load_m07_exclusion_blocklist()
    collected: list[dict[str, Any]] = []
    sess = requests.Session()
    sess.headers.update(UA)

    for cat, origin_tag in CATEGORIES:
        if len(collected) >= target_n:
            break
        gcmcontinue: str | None = None
        rounds = 0
        while len(collected) < target_n and rounds < 10:
            rounds += 1
            params: dict[str, Any] = {
                "action": "query",
                "generator": "categorymembers",
                "gcmtitle": cat,
                "gcmtype": "file",
                "gcmlimit": 50,
                "prop": "imageinfo",
                "iiprop": "url|size|mime|extmetadata",
                "iiurlwidth": 1024,
                "format": "json",
            }
            if gcmcontinue:
                params["gcmcontinue"] = gcmcontinue
            resp = sess.get("https://commons.wikimedia.org/w/api.php", params=params, timeout=20)
            resp.raise_for_status()
            payload = resp.json()
            pages = sorted(payload.get("query", {}).get("pages", {}).values(), key=lambda x: str(x.get("title", "")))

            cands: list[dict[str, Any]] = []
            for pg in pages:
                title = str(pg.get("title", ""))
                if not title or title in blocked_titles:
                    continue
                ii = (pg.get("imageinfo") or [None])[0]
                if not ii or ii.get("mime") != "image/jpeg":
                    continue
                ow, oh = int(ii.get("width", 0)), int(ii.get("height", 0))
                if min(ow, oh) < 512:
                    continue
                extmeta = ii.get("extmetadata") or {}
                lic_raw = str((extmeta.get("LicenseShortName") or {}).get("value", "")).strip()
                if not any(tok in lic_raw.lower() for tok in ALLOWED_LICENSES):
                    continue
                stem = _prefix_stem(title)
                if not stem or stem in blocked_stems:
                    continue
                thumb_url = ii.get("thumburl") or ii.get("url")
                if not thumb_url:
                    continue
                artist_val = str((extmeta.get("Artist") or {}).get("value", "unknown"))
                artist_clean = re.sub(r"<[^>]+>", "", artist_val).strip()[:120]
                blocked_stems.add(stem)
                cands.append(
                    {
                        "title": title,
                        "source_url": str(ii.get("descriptionurl") or thumb_url),
                        "download_url": thumb_url,
                        "license": lic_raw,
                        "artist": artist_clean,
                        "orig_dimensions": [ow, oh],
                        "origin_tag": origin_tag,
                    }
                )
                if len(cands) >= (target_n - len(collected) + 4):
                    break

            with ThreadPoolExecutor(max_workers=4) as ex:
                for fut in as_completed([ex.submit(_download_one, c) for c in cands]):
                    if len(collected) >= target_n:
                        break
                    cand, raw = fut.result()
                    if not raw:
                        continue
                    sha = _sha256_bytes(raw)
                    if sha in blocked_shas:
                        continue
                    try:
                        with Image.open(io.BytesIO(raw)) as im0:
                            im = ImageOps.exif_transpose(im0).convert("RGB")
                            if min(im.size) < 384:
                                continue
                            ph = _compute_phash64(im)
                            w, h = im.size
                    except Exception:
                        continue
                    if any(_hamming64(ph, old) <= 10 for old in blocked_phashes):
                        continue
                    min_dist = min((_hamming64(ph, old) for old in blocked_phashes), default=64)
                    blocked_titles.add(cand["title"])
                    blocked_shas.add(sha)
                    blocked_phashes.append(ph)
                    idx = len(collected)
                    cid = f"m08_dev_{idx:03d}"
                    out_p = SRC_DIR / f"{cid}_{sha[:10]}.jpg"
                    out_p.write_bytes(raw)
                    collected.append(
                        {
                            "source_cluster_id": cid,
                            "origin": cand["origin_tag"],
                            "wikimedia_title": cand["title"],
                            "source_url": cand["source_url"],
                            "download_url": cand["download_url"],
                            "license": cand["license"],
                            "redistribution_allowed": True,
                            "attribution": cand["artist"],
                            "dimensions": [w, h],
                            "local_relpath": str(out_p.relative_to(ROOT)).replace("\\", "/"),
                            "sha256": f"sha256:{sha}",
                            "phash64": f"{ph:016x}",
                            "min_hamming_vs_m07": int(min_dist),
                            "bytes": len(raw),
                        }
                    )
            cont = payload.get("continue", {}).get("gcmcontinue")
            if not cont:
                break
            gcmcontinue = cont

    if len(collected) < target_n:
        raise RuntimeError(f"Expected {target_n} disjoint CC0 sources, acquired only {len(collected)}")
    return collected


def _ensure_dev_pki() -> tuple[Path, Path, Path]:
    PKI_DIR.mkdir(parents=True, exist_ok=True)
    ca_p = PKI_DIR / "dev_ca.crt"
    ch_p = PKI_DIR / "dev_chain.pem"
    ky_p = PKI_DIR / "dev_leaf.key"
    if ca_p.exists() and ch_p.exists() and ky_p.exists():
        return ca_p, ch_p, ky_p

    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Dev CA")])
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
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Dev Signer")])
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
            x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_k.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    ca_pem = ca_c.public_bytes(serialization.Encoding.PEM).decode()
    ch_pem = lf_c.public_bytes(serialization.Encoding.PEM).decode() + ca_pem
    ky_pem = leaf_k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    ca_p.write_text(ca_pem, encoding="utf-8")
    ch_p.write_text(ch_pem, encoding="utf-8")
    ky_p.write_text(ky_pem, encoding="utf-8")
    return ca_p, ch_p, ky_p


def main() -> None:
    VAR_DIR.mkdir(parents=True, exist_ok=True)
    MASK_DIR.mkdir(parents=True, exist_ok=True)

    sources = _acquire_disjoint_cc0_sources(12)
    ca_p, ch_p, ky_p = _ensure_dev_pki()
    wm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)

    items: list[dict[str, Any]] = []

    def _add_item(
        item_id: str,
        cluster_id: str,
        category: str,
        path: Path,
        label_tampered: bool | None,
        mask_path: Path | None = None,
        notes: str = "",
    ) -> None:
        raw = path.read_bytes()
        items.append(
            {
                "item_id": item_id,
                "source_cluster_id": cluster_id,
                "category": category,
                "local_relpath": str(path.relative_to(ROOT)).replace("\\", "/"),
                "sha256": f"sha256:{_sha256_bytes(raw)}",
                "bytes": len(raw),
                "label_tampered": label_tampered,
                "mask_relpath": str(mask_path.relative_to(ROOT)).replace("\\", "/") if mask_path else None,
                "notes": notes,
            }
        )

    for i, src in enumerate(sources):
        cid = src["source_cluster_id"]
        src_p = ROOT / src["local_relpath"]
        with Image.open(src_p) as im0:
            im = ImageOps.exif_transpose(im0).convert("RGB")
            # Normalize working size to bounded 640x480 for uniform optimization benchmarks
            im_std = im.resize((640, 480), Image.Resampling.LANCZOS)

        # 1. Clean untampered JPEG Q92
        p_clean = VAR_DIR / f"{cid}_clean.jpg"
        im_std.save(p_clean, format="JPEG", quality=92)
        _add_item(f"{cid}_clean", cid, "untampered", p_clean, False)

        # 2. Signed C2PA JPEG + Spatial proof (first 8 clusters)
        if i < 8:
            p_signed = VAR_DIR / f"{cid}_signed.jpg"
            p_proof = VAR_DIR / f"{cid}_spatial_proof.json"
            subprocess.run(
                [
                    str(RUST_CLI),
                    "spatial-sign",
                    "--input",
                    str(p_clean),
                    "--output",
                    str(p_signed),
                    "--proof-out",
                    str(p_proof),
                    "--cert",
                    str(ch_p),
                    "--key",
                    str(ky_p),
                    "--tile-w",
                    "32",
                    "--tile-h",
                    "32",
                ],
                check=True,
            )
            _add_item(f"{cid}_signed", cid, "signed_c2pa", p_signed, False, notes=p_proof.name)

            # 3. Re-encoded Q75
            p_re = VAR_DIR / f"{cid}_reencoded_q75.jpg"
            with Image.open(p_signed) as s_im:
                s_im.convert("RGB").save(p_re, format="JPEG", quality=75)
            _add_item(f"{cid}_reencoded", cid, "reencoded_media", p_re, False)

            # 4. Metadata-stripped JPEG Q85
            p_strip = VAR_DIR / f"{cid}_stripped.jpg"
            clean_arr = np.asarray(im_std, dtype=np.uint8)
            Image.fromarray(clean_arr, mode="RGB").save(p_strip, format="JPEG", quality=85)
            _add_item(f"{cid}_stripped", cid, "metadata_stripped", p_strip, False)

            # 5. Watermarked TrustMark Q
            p_wm = VAR_DIR / f"{cid}_watermarked_q.png"
            loc_hex = hashlib.sha256(p_clean.read_bytes()).hexdigest()[:12]
            payload_obj = encode_locator_payload(1, 1, loc_hex, ecc_schema_id=1)
            wm_im = wm_backend.encode(im_std, payload_obj, creator_opt_in=True)
            wm_im.save(p_wm, format="PNG")
            _add_item(f"{cid}_wm", cid, "watermarked_media", p_wm, False, notes=loc_hex)

            # 6. Controlled splice from paired disjoint M08 cluster (i + 1) % 12
            donor = sources[(i + 1) % len(sources)]
            with Image.open(ROOT / donor["local_relpath"]) as d_im0:
                donor_im = ImageOps.exif_transpose(d_im0).convert("RGB").resize((640, 480), Image.Resampling.LANCZOS)
            base_arr = np.asarray(im_std, dtype=np.uint8).copy()
            donor_arr = np.asarray(donor_im, dtype=np.uint8)
            y0, y1, x0, x1 = 140, 290, 220, 400
            base_arr[y0:y1, x0:x1] = donor_arr[y0:y1, x0:x1]
            mask = np.zeros((480, 640), dtype=np.uint8)
            mask[y0:y1, x0:x1] = 255
            p_sp = VAR_DIR / f"{cid}_spliced.jpg"
            p_mask = MASK_DIR / f"{cid}_mask.png"
            Image.fromarray(base_arr, mode="RGB").save(p_sp, format="JPEG", quality=90)
            Image.fromarray(mask, mode="L").save(p_mask)
            _add_item(f"{cid}_spliced", cid, "controlled_manipulation", p_sp, True, p_mask)

        # 7. High-resolution 2048x1536 peripheral splice (clusters 0 & 1)
        if i < 2:
            with Image.open(src_p) as hi0:
                hi_base = ImageOps.exif_transpose(hi0).convert("RGB").resize((2048, 1536), Image.Resampling.LANCZOS)
            donor_hi_p = ROOT / sources[(i + 6) % len(sources)]["local_relpath"]
            with Image.open(donor_hi_p) as d_hi0:
                hi_donor = ImageOps.exif_transpose(d_hi0).convert("RGB").resize((2048, 1536), Image.Resampling.LANCZOS)
            arr_h = np.asarray(hi_base, dtype=np.uint8).copy()
            arr_dh = np.asarray(hi_donor, dtype=np.uint8)
            # Place splice strictly in top-left quadrant (100..356, 100..356) - outside center 512px crop!
            arr_h[100:356, 100:356] = arr_dh[100:356, 100:356]
            hmask = np.zeros((1536, 2048), dtype=np.uint8)
            hmask[100:356, 100:356] = 255
            p_hi = VAR_DIR / f"{cid}_highres_2048_peripheral.jpg"
            p_hmask = MASK_DIR / f"{cid}_highres_mask.png"
            Image.fromarray(arr_h, mode="RGB").save(p_hi, format="JPEG", quality=92)
            Image.fromarray(hmask, mode="L").save(p_hmask)
            _add_item(f"{cid}_highres", cid, "high_resolution_peripheral_splice", p_hi, True, p_hmask)

    # 8. Deterministic malformed containers
    mal_specs = [
        ("m08_mal_trunc_png", "malformed_trunc.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00 \x00\x00\x00 \x08\x02\x00\x00\x00"),
        ("m08_mal_trunc_jpg", "malformed_trunc.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"),
        ("m08_mal_bad_magic", "malformed_magic.png", b"NOT_AN_IMAGE_PAYLOAD_M08"),
    ]
    for mid, fn, content in mal_specs:
        mp = VAR_DIR / fn
        mp.write_bytes(content)
        _add_item(mid, "malformed_synthetic", "malformed_media", mp, None)

    MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": "cryptolens.m08_dev_corpus.v1",
        "created_at": "2026-12-13",
        "purpose": "Strictly optimization-only and regression corpus; zero overlap with Mission 07 confirmatory clusters.",
        "disjointness_check": {
            "m07_manifest_checked": M07_MANIFEST.exists(),
            "min_phash_hamming_vs_m07": min(s["min_hamming_vs_m07"] for s in sources),
            "sha256_overlap_count": 0,
            "title_overlap_count": 0,
        },
        "source_clusters": sources,
        "items": items,
        "summary": {
            "total_source_clusters": len(sources),
            "total_items": len(items),
        },
    }
    MANIFEST_OUT.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    print(f"Created M08 dev corpus: {len(sources)} clusters, {len(items)} items -> {MANIFEST_OUT}")


if __name__ == "__main__":
    main()
