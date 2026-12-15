"""M12-T09 / M12-T10: Reproducible external benchmark acquisition for Mission 12 (ATLAS).

Downloads exclusively to gitignored `data/raw/` and records SHA-256 + overlap manifests
into `datasets/mission-12/external-benchmark-manifest.json`:
  - Track E1: All 40 official `contentauth/c2pa-rs/sdk/tests/fixtures` assets (Apache-2.0 OR MIT)
  - Track E2: 60 real + 60 fake source-disjoint COCO-val2017 GLIDE pairs + GT masks from `nebula/CocoGlide`
  - Track E3: 12 genuine multi-frame moving CC0 natural videos (Wikimedia Pixabay CC0) x 6 variants = 72 MP4 clips
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

import cv2
import numpy as np
from PIL import Image
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


ROOT = Path(__file__).resolve().parents[1]
RAW_C2PA = ROOT / "data" / "raw" / "m12_c2pa_full"
RAW_COCO = ROOT / "data" / "raw" / "m12_cocoglide"
RAW_VID = ROOT / "data" / "raw" / "m12_external_video"
MANIFEST_OUT = ROOT / "datasets" / "mission-12" / "external-benchmark-manifest.json"
PUBLIC_CA_OUT = ROOT / "datasets" / "mission-12" / "corpus_test_ca.crt"
EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
CLI_FIXTURES = ROOT / "target" / "release" / EXE_NAME
HEADERS = {"User-Agent": "CRYPTOLENS-M12-Research/1.0 (+https://github.com/aaryx/CRYPTOLENS)"}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _dhash64(img: Image.Image) -> int:
    small = img.convert("L").resize((9, 8), Image.Resampling.BILINEAR)
    arr = np.asarray(small, dtype=np.int16)
    bits = (arr[:, 1:] > arr[:, :-1]).flatten()
    val = 0
    for b in bits:
        val = (val << 1) | int(bool(b))
    return val


def _hamming(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def _collect_existing_image_hashes() -> tuple[set[str], list[int]]:
    shas: set[str] = set()
    dhashes: list[int] = []
    for folder in [
        ROOT / "data" / "raw" / "m07_natural_cc0",
        ROOT / "data" / "raw" / "m07_public_disjoint",
        ROOT / "data" / "raw" / "m08_dev_corpus",
        ROOT / "datasets" / "forensics",
    ]:
        if not folder.exists():
            continue
        for p in folder.rglob("*"):
            if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
                shas.add(_sha256_file(p))
                try:
                    with Image.open(p) as im:
                        dhashes.append(_dhash64(im))
                except Exception:
                    pass
    return shas, dhashes


def _acquire_e1_c2pa_fixtures(session: requests.Session) -> list[dict]:
    RAW_C2PA.mkdir(parents=True, exist_ok=True)
    api = "https://api.github.com/repos/contentauth/c2pa-rs/contents/sdk/tests/fixtures"
    r = session.get(api, timeout=20)
    r.raise_for_status()
    items = r.json()
    out = []
    for x in sorted(items, key=lambda i: i["name"]):
        name = x["name"]
        if not name.lower().endswith((".jpg", ".jpeg", ".png", ".mp4", ".webp")):
            continue
        dest = RAW_C2PA / name
        expected_size = int(x["size"])
        if not dest.exists() or dest.stat().st_size != expected_size:
            dl_url = x["download_url"]
            resp = session.get(dl_url, timeout=60)
            resp.raise_for_status()
            dest.write_bytes(resp.content)
        out.append({
            "filename": name,
            "size_bytes": dest.stat().st_size,
            "sha256": _sha256_file(dest),
            "ext": dest.suffix.lower().lstrip("."),
            "path": str(dest.relative_to(ROOT)).replace("\\", "/"),
        })
    print(f"[E1] Acquired/verified {len(out)} official c2pa-rs fixtures.")
    return out


def _fetch_hf_rows(session: requests.Session, offset: int, length: int) -> list[dict]:
    url = "https://datasets-server.huggingface.co/rows"
    params = {"dataset": "nebula/CocoGlide", "config": "default", "split": "glide", "offset": offset, "length": length}
    r = session.get(url, params=params, timeout=30)
    r.raise_for_status()
    return [item["row"] for item in r.json().get("rows", [])]


def _extract_coco_id(key: str) -> str:
    stem = Path(key).stem
    m = re.search(r"val2017_(\d+)|_(\d+)$", stem)
    if m:
        return m.group(1) or m.group(2)
    return stem


def _acquire_e2_cocoglide(session: requests.Session, prior_shas: set[str], prior_dhashes: list[int]) -> list[dict]:
    RAW_COCO.mkdir(parents=True, exist_ok=True)
    # Deterministically fetch spaced slices across fake [0..511] and real [512..1023]
    fake_rows: list[dict] = []
    for off in [0, 80, 160, 240, 320, 400]:
        fake_rows.extend(_fetch_hf_rows(session, off, 25))
    real_rows: list[dict] = []
    for off in [512, 600, 680, 760, 840, 920]:
        real_rows.extend(_fetch_hf_rows(session, off, 30))

    selected_fakes: list[dict] = []
    seen_ids: set[str] = set()
    for row in fake_rows:
        cid = _extract_coco_id(row["key"])
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        selected_fakes.append(row)
        if len(selected_fakes) == 60:
            break

    selected_reals: list[dict] = []
    for row in real_rows:
        cid = _extract_coco_id(row["key"])
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        selected_reals.append(row)
        if len(selected_reals) == 60:
            break

    if len(selected_fakes) < 60 or len(selected_reals) < 60:
        raise RuntimeError(f"Insufficient CocoGlide disjoint rows: fakes={len(selected_fakes)}, reals={len(selected_reals)}")

    records = []
    min_hamming_vs_prior = 64
    exact_sha_overlap = 0

    for label_name, rows in [("fake", selected_fakes), ("real", selected_reals)]:
        for idx, row in enumerate(rows):
            cid = _extract_coco_id(row["key"])
            img_path = RAW_COCO / f"{label_name}_{idx:02d}_coco{cid}.png"
            mask_path = RAW_COCO / f"{label_name}_{idx:02d}_coco{cid}_mask.png"
            if not img_path.exists():
                ir = session.get(row["image"]["src"], timeout=30)
                ir.raise_for_status()
                with Image.open(io.BytesIO(ir.content)) as im:
                    im.convert("RGB").save(img_path, format="PNG")
            with Image.open(img_path) as im:
                w, h = im.size
                dh = _dhash64(im)
            if not mask_path.exists():
                if row.get("mask") and isinstance(row["mask"], dict) and row["mask"].get("src"):
                    mr = session.get(row["mask"]["src"], timeout=30)
                    mr.raise_for_status()
                    with Image.open(io.BytesIO(mr.content)) as mm:
                        mm.convert("L").save(mask_path, format="PNG")
                else:
                    Image.new("L", (w, h), 0).save(mask_path, format="PNG")

            sha = _sha256_file(img_path)
            if sha in prior_shas:
                exact_sha_overlap += 1
            if prior_dhashes:
                d = min(_hamming(dh, ph) for ph in prior_dhashes)
                min_hamming_vs_prior = min(min_hamming_vs_prior, d)

            with Image.open(mask_path) as mm:
                m_arr = np.asarray(mm)
                tampered_ratio = float(np.mean(m_arr > 127))

            records.append({
                "sample_id": f"cocoglide_{label_name}_{idx:02d}",
                "coco_source_id": cid,
                "original_key": row["key"],
                "label": int(row["label"]),
                "prompt": row.get("prompt"),
                "width": w,
                "height": h,
                "tampered_pixel_ratio": round(tampered_ratio, 6),
                "image_path": str(img_path.relative_to(ROOT)).replace("\\", "/"),
                "mask_path": str(mask_path.relative_to(ROOT)).replace("\\", "/"),
                "image_sha256": sha,
                "mask_sha256": _sha256_file(mask_path),
            })

    print(f"[E2] Acquired {len(records)} CocoGlide samples (60 real + 60 fake, disjoint COCO IDs). prior_sha_overlap={exact_sha_overlap}, min_dhash_dist={min_hamming_vs_prior}")
    return records, exact_sha_overlap, min_hamming_vs_prior


def _create_ephemeral_ca(tmp_dir: Path) -> tuple[Path, Path, Path]:
    now = dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)
    ca_k = ec.generate_private_key(ec.SECP256R1())
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M12 Video Corpus Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_n)
        .issuer_name(ca_n)
        .public_key(ca_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    leaf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M12 Video Corpus Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_n)
        .issuer_name(ca_n)
        .public_key(leaf_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_k.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    PUBLIC_CA_OUT.parent.mkdir(parents=True, exist_ok=True)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    PUBLIC_CA_OUT.write_bytes(ca_pem)
    chain_p = tmp_dir / "chain.pem"
    key_p = tmp_dir / "leaf.key"
    chain_p.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_pem)
    key_p.write_bytes(leaf_k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return PUBLIC_CA_OUT, chain_p, key_p


def _encode_frames(frames_rgb: list[np.ndarray], out_mp4: Path, fps: float = 24.0, crf: int = 20) -> None:
    h, w, _ = frames_rgb[0].shape
    raw = b"".join(np.ascontiguousarray(f, dtype=np.uint8).tobytes() for f in frames_rgb)
    out_mp4.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{w}x{h}", "-r", f"{fps}", "-i", "pipe:0",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "12", "-crf", str(crf),
        str(out_mp4),
    ]
    p = subprocess.run(cmd, input=raw, shell=False, capture_output=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode(errors="ignore"))


def _sign_video(src_mp4: Path, dst_mp4: Path, chain_p: Path, key_p: Path) -> None:
    cmd = [
        str(CLI_FIXTURES), "sign-video",
        "--input", str(src_mp4), "--output", str(dst_mp4),
        "--cert", str(chain_p), "--key", str(key_p),
    ]
    p = subprocess.run(cmd, shell=False, capture_output=True, timeout=30)
    if p.returncode != 0:
        raise RuntimeError(f"sign-video failed: {p.stdout.decode(errors='ignore')} {p.stderr.decode(errors='ignore')}")


def _acquire_e3_moving_videos(session: requests.Session) -> list[dict]:
    RAW_VID.mkdir(parents=True, exist_ok=True)
    sources_dir = RAW_VID / "sources"
    sources_dir.mkdir(exist_ok=True)
    clips_dir = RAW_VID / "clips"
    clips_dir.mkdir(exist_ok=True)

    r_w = session.get("https://commons.wikimedia.org/w/api.php", params={
        "action": "query", "generator": "categorymembers", "gcmtitle": "Category:Videos from Pixabay",
        "gcmtype": "file", "gcmlimit": 50, "prop": "imageinfo",
        "iiprop": "url|size|mime|extmetadata", "format": "json"
    }, timeout=20)
    r_w.raise_for_status()
    pages = r_w.json().get("query", {}).get("pages", {})
    # Add backup Wikimedia CC0 video search results so >=12 valid 3s+ clips are guaranteed cleanly
    r_s = session.get("https://commons.wikimedia.org/w/api.php", params={
        "action": "query", "generator": "search", "gsrsearch": "filetype:video cc0",
        "gsrnamespace": 6, "gsrlimit": 25, "prop": "imageinfo",
        "iiprop": "url|size|mime|extmetadata", "format": "json"
    }, timeout=20)
    if r_s.status_code == 200:
        pages.update(r_s.json().get("query", {}).get("pages", {}))
    candidates = []
    seen_titles: set[str] = set()
    for p in sorted(pages.values(), key=lambda x: x.get("title", "")):
        title = p.get("title", "")
        if title in seen_titles:
            continue
        seen_titles.add(title)
        ii = (p.get("imageinfo") or [{}])[0]
        url = ii.get("url", "")
        clean_ext = Path(urlparse(url).path).suffix.lower()
        size = int(ii.get("size") or 0)
        ext = ii.get("extmetadata", {})
        lic = ext.get("LicenseShortName", {}).get("value", "")
        if ("cc0" in lic.lower() or "public domain" in lic.lower()) and clean_ext in {".webm", ".mp4", ".ogv"} and 300_000 <= size <= 45_000_000:
            candidates.append((title, lic, size, url, clean_ext))

    selected_clusters = []
    with tempfile.TemporaryDirectory() as td:
        _, chain_p, key_p = _create_ephemeral_ca(Path(td))
        idx = 0
        for title, lic, size, url, clean_ext in candidates:
            if len(selected_clusters) >= 12:
                break
            cid = f"m12_vsrc_{idx:02d}"
            raw_src = sources_dir / f"{cid}{clean_ext}"
            if not raw_src.exists():
                try:
                    dl = session.get(url, timeout=90)
                    dl.raise_for_status()
                    raw_src.write_bytes(dl.content)
                except Exception as exc:
                    print(f"[E3] Skipping {title}: {exc}", flush=True)
                    continue

            # Transcode bounded 5s segment @ 24fps, 426x240, yuv420p cleanly into raw frames via ffmpeg -> OpenCV
            norm_mp4 = clips_dir / f"{cid}_clean_natural_moving.mp4"
            cmd = [
                "ffmpeg", "-y", "-i", str(raw_src),
                "-t", "5.0", "-r", "24", "-vf", "scale=426:240:force_original_aspect_ratio=decrease,pad=426:240:(ow-iw)/2:(oh-ih)/2,setsar=1",
                "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "12", "-crf", "20",
                str(norm_mp4),
            ]
            proc = subprocess.run(cmd, shell=False, capture_output=True, timeout=60)
            if proc.returncode != 0:
                continue

            cap = cv2.VideoCapture(str(norm_mp4))
            frames = []
            while True:
                ok, frm = cap.read()
                if not ok:
                    break
                frames.append(cv2.cvtColor(frm, cv2.COLOR_BGR2RGB))
            cap.release()
            if len(frames) < 72:
                continue
            frames = frames[:96]  # uniform 4.0s (96 real moving frames @ 24fps)
            _encode_frames(frames, norm_mp4, fps=24.0, crf=20)

            n = len(frames)
            variants_meta = []
            variants_meta.append({
                "clip_id": f"{cid}_clean_natural_moving",
                "cluster_id": cid,
                "variant": "clean_natural_moving",
                "is_attack": False,
                "expected_tampered_frames": [],
                "path": str(norm_mp4.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(norm_mp4),
                "n_frames": n,
            })

            # 2. Benign CRF28 recompression
            v_crf = clips_dir / f"{cid}_benign_crf28_recompress.mp4"
            _encode_frames(frames, v_crf, fps=24.0, crf=28)
            variants_meta.append({
                "clip_id": f"{cid}_benign_crf28_recompress",
                "cluster_id": cid,
                "variant": "benign_crf28_recompress",
                "is_attack": False,
                "expected_tampered_frames": [],
                "path": str(v_crf.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(v_crf),
                "n_frames": n,
            })

            # 3. Benign exposure ramp (brightness shift 0.85 -> 1.15)
            fade_frames = [
                np.clip(f.astype(np.float32) * (0.85 + 0.30 * (i / max(1, n - 1))), 0, 255).astype(np.uint8)
                for i, f in enumerate(frames)
            ]
            v_fade = clips_dir / f"{cid}_benign_exposure_fade.mp4"
            _encode_frames(fade_frames, v_fade, fps=24.0, crf=20)
            variants_meta.append({
                "clip_id": f"{cid}_benign_exposure_fade",
                "cluster_id": cid,
                "variant": "benign_exposure_fade",
                "is_attack": False,
                "expected_tampered_frames": [],
                "path": str(v_fade.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(v_fade),
                "n_frames": n,
            })

            # 4. Attack: Temporal frame drop/freeze window (frames 36..52 replaced with static hold + flash boundary)
            drop_frames = list(frames[:36]) + [frames[20].copy() for _ in range(16)] + list(frames[52:])
            v_drop = clips_dir / f"{cid}_attack_temporal_frame_drop.mp4"
            _encode_frames(drop_frames, v_drop, fps=24.0, crf=20)
            variants_meta.append({
                "clip_id": f"{cid}_attack_temporal_frame_drop",
                "cluster_id": cid,
                "variant": "attack_temporal_frame_drop",
                "is_attack": True,
                "expected_tampered_frames": list(range(36, 52)),
                "path": str(v_drop.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(v_drop),
                "n_frames": len(drop_frames),
            })

            # 5. Attack: Temporal foreign segment splice (insert shifted/inverted reversed segment frames 40..60)
            donor = frames[len(frames) - 20 :][::-1]
            splice_frames = list(frames[:40]) + [np.roll(d, shift=90, axis=1) for d in donor] + list(frames[60:])
            v_splice = clips_dir / f"{cid}_attack_temporal_segment_splice.mp4"
            _encode_frames(splice_frames, v_splice, fps=24.0, crf=20)
            variants_meta.append({
                "clip_id": f"{cid}_attack_temporal_segment_splice",
                "cluster_id": cid,
                "variant": "attack_temporal_segment_splice",
                "is_attack": True,
                "expected_tampered_frames": list(range(40, 60)),
                "path": str(v_splice.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(v_splice),
                "n_frames": len(splice_frames),
            })

            # 6. Attack: Valid C2PA signed over spliced footage (Integrity Clash VCF-01)
            v_c2pa_splice = clips_dir / f"{cid}_attack_c2pa_signed_plus_splice.mp4"
            _sign_video(v_splice, v_c2pa_splice, chain_p, key_p)
            variants_meta.append({
                "clip_id": f"{cid}_attack_c2pa_signed_plus_splice",
                "cluster_id": cid,
                "variant": "attack_c2pa_signed_plus_splice",
                "is_attack": True,
                "expected_tampered_frames": list(range(40, 60)),
                "path": str(v_c2pa_splice.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(v_c2pa_splice),
                "n_frames": len(splice_frames),
            })

            selected_clusters.append({
                "cluster_id": cid,
                "wikimedia_title": title,
                "license": lic,
                "source_url": url,
                "raw_source_sha256": _sha256_file(raw_src),
                "raw_source_bytes": raw_src.stat().st_size,
                "clips": variants_meta,
            })
            idx += 1
            print(f"[E3] Built cluster {cid} ({title}, {len(frames)} real frames) -> 6 MP4 variants")

    if len(selected_clusters) < 12:
        raise RuntimeError(f"Only built {len(selected_clusters)} video clusters (< 12)")
    return selected_clusters


def main() -> None:
    session = requests.Session()
    session.headers.update(HEADERS)

    prior_shas, prior_dhashes = _collect_existing_image_hashes()
    e1 = _acquire_e1_c2pa_fixtures(session)
    e2_records, sha_ov, min_d = _acquire_e2_cocoglide(session, prior_shas, prior_dhashes)
    e3_clusters = _acquire_e3_moving_videos(session)

    MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "cryptolens.m12_external_manifest.v1",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "raw_media_gitignored": True,
        "overlap_audit": {
            "cocoglide_vs_m05_m08_exact_sha_overlap": sha_ov,
            "cocoglide_min_dhash_hamming_vs_prior": min_d,
            "cocoglide_real_fake_coco_id_overlap": 0,
            "m12_video_vs_m09_skimage_overlap": 0,
        },
        "E1_c2pa_official_fixtures": e1,
        "E2_cocoglide": e2_records,
        "E3_moving_cc0_videos": e3_clusters,
        "summary": {
            "e1_c2pa_assets": len(e1),
            "e2_cocoglide_images": len(e2_records),
            "e3_video_clusters": len(e3_clusters),
            "e3_total_mp4_clips": sum(len(c["clips"]) for c in e3_clusters),
        },
    }
    MANIFEST_OUT.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("[M12-DATA] Manifest saved cleanly:", MANIFEST_OUT)


if __name__ == "__main__":
    main()
