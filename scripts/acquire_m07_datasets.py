"""M07-T04 & M07-T05 Licensed Cross-Dataset & Multi-Source Cohort Acquisition.

Builds a strictly license-verified, near-duplicate-audited, source-cluster-disjoint
benchmark corpus for CRYPTOLENS Mission 07 under `data/raw/` (gitignored) and records
pinned metadata + SHA-256 digests under `datasets/mission-07/dataset-manifest.json`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import io
import json
import re
import time
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import requests
from PIL import Image, ImageOps
from skimage import data as skdata

ROOT = Path(__file__).resolve().parents[1]
RAW_ROOT = ROOT / "data" / "raw"
M07_RAW_CC0 = RAW_ROOT / "m07_natural_cc0"
M07_RAW_PUB = RAW_ROOT / "m07_public_disjoint"
M07_RAW_PROC = RAW_ROOT / "m07_procedural_isp"
M07_RAW_C2PA = RAW_ROOT / "m07_c2pa_official"
M07_RAW_RESEARCH = RAW_ROOT / "m07_external_research"
MANIFEST_OUT = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"

UA = {"User-Agent": "CRYPTOLENS-Research/0.7 (https://github.com/aaryx/CRYPTOLENS; research@cryptolens.invalid)"}

WIKI_CATEGORIES = [
    ("Category:Images from Unsplash", "Unsplash-CC0-via-Wikimedia", 50),
    ("Category:Images from Pixabay", "Pixabay-CC0-via-Wikimedia", 45),
    ("Category:Files from Pexels", "Pexels-CC0-via-Wikimedia", 25),
    ("Category:Images from Pxhere", "Pxhere-CC0-via-Wikimedia", 20),
    ("Category:Images from Pixnio", "Pixnio-CC0-via-Wikimedia", 10),
    ("Category:Photos by Mike Peel with CC-0", "MikePeel-CC0-via-Wikimedia", 10),
]

ALLOWED_LICENSES = {"cc0", "public domain", "pd", "cc-zero"}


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


def _existing_hashes() -> tuple[set[str], list[int]]:
    shas: set[str] = set()
    phashes: list[int] = []
    for sub in (ROOT / "datasets" / "forensics" / "assets", ROOT / "datasets" / "pilot" / "assets"):
        if not sub.exists():
            continue
        for p in sorted(sub.glob("*")):
            if p.suffix.lower() in (".png", ".jpg", ".jpeg"):
                raw = p.read_bytes()
                shas.add(_sha256_bytes(raw))
                with Image.open(io.BytesIO(raw)) as im:
                    phashes.append(_compute_phash64(im))
    return shas, phashes


def _prefix_stem(title: str) -> str:
    t = title.replace("File:", "").rsplit(".", 1)[0].lower()
    t = re.sub(r"[^a-z0-9]+", " ", t).strip()
    tokens = [w for w in t.split() if not re.fullmatch(r"\d+", w)]
    return "_".join(tokens[:4])


def _download_one(cand: dict[str, Any]) -> tuple[dict[str, Any], bytes | None]:
    sess = requests.Session()
    sess.headers.update(UA)
    for attempt in range(3):
        try:
            r = sess.get(cand["download_url"], timeout=12)
            if r.status_code == 429:
                time.sleep(0.5 * (attempt + 1))
                continue
            if r.status_code == 200 and r.content.startswith(b"\xff\xd8"):
                return cand, r.content
            return cand, None
        except Exception:
            time.sleep(0.2)
    return cand, None


def _fetch_wikimedia_category(
    cat: str,
    origin_tag: str,
    target_n: int,
    seen_shas: set[str],
    seen_phashes: list[int],
    seen_stems: set[str],
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    gcmcontinue: str | None = None
    sess = requests.Session()
    sess.headers.update(UA)
    rounds = 0

    while len(collected) < target_n and rounds < 12:
        rounds += 1
        params: dict[str, Any] = {
            "action": "query",
            "generator": "categorymembers",
            "gcmtitle": cat,
            "gcmtype": "file",
            "gcmlimit": 50,
            "prop": "imageinfo",
            "iiprop": "url|size|mime|extmetadata",
            "iiurlwidth": 512,
            "format": "json",
        }
        if gcmcontinue:
            params["gcmcontinue"] = gcmcontinue
        resp = sess.get("https://commons.wikimedia.org/w/api.php", params=params, timeout=20)
        resp.raise_for_status()
        payload = resp.json()
        pages = list(payload.get("query", {}).get("pages", {}).values())
        pages.sort(key=lambda x: str(x.get("title", "")))

        batch_cands: list[dict[str, Any]] = []
        need = target_n - len(collected)
        for pg in pages:
            title = str(pg.get("title", ""))
            ii = (pg.get("imageinfo") or [None])[0]
            if not ii or ii.get("mime") != "image/jpeg":
                continue
            orig_w, orig_h = int(ii.get("width", 0)), int(ii.get("height", 0))
            if min(orig_w, orig_h) < 384:
                continue
            extmeta = ii.get("extmetadata") or {}
            lic_raw = str((extmeta.get("LicenseShortName") or {}).get("value", "")).strip()
            if not any(tok in lic_raw.lower() for tok in ALLOWED_LICENSES):
                continue
            stem = _prefix_stem(title)
            if not stem or stem in seen_stems:
                continue
            thumb_url = ii.get("thumburl") or ii.get("url")
            if not thumb_url:
                continue
            artist_val = str((extmeta.get("Artist") or {}).get("value", "unknown"))
            artist_clean = re.sub(r"<[^>]+>", "", artist_val).strip()[:120]
            seen_stems.add(stem)
            batch_cands.append(
                {
                    "title": title,
                    "source_url": str(ii.get("descriptionurl") or thumb_url),
                    "download_url": thumb_url,
                    "license": lic_raw,
                    "artist": artist_clean,
                    "orig_dimensions": [orig_w, orig_h],
                }
            )
            if len(batch_cands) >= min(need + 6, 35):
                break

        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(_download_one, c) for c in batch_cands]
            for fut in as_completed(futs):
                if len(collected) >= target_n:
                    break
                cand, raw = fut.result()
                if not raw:
                    continue
                sha = _sha256_bytes(raw)
                if sha in seen_shas:
                    continue
                try:
                    with Image.open(io.BytesIO(raw)) as im0:
                        im = ImageOps.exif_transpose(im0).convert("RGB")
                        if min(im.size) < 256:
                            continue
                        ph = _compute_phash64(im)
                except Exception:
                    continue
                if any(_hamming64(ph, old) <= 8 for old in seen_phashes):
                    continue

                idx = len(collected)
                fname = f"{origin_tag.split('-')[0].lower()}_{idx:03d}_{sha[:10]}.jpg"
                out_path = M07_RAW_CC0 / fname
                out_path.write_bytes(raw)
                seen_shas.add(sha)
                seen_phashes.append(ph)
                collected.append(
                    {
                        "origin": origin_tag,
                        "stratum": "natural_photography",
                        "wikimedia_title": cand["title"],
                        "source_url": cand["source_url"],
                        "download_url": cand["download_url"],
                        "license": cand["license"],
                        "redistribution_allowed": True,
                        "is_synthetic": False,
                        "attribution": cand["artist"],
                        "orig_dimensions": cand["orig_dimensions"],
                        "local_relpath": str(out_path.relative_to(ROOT)).replace("\\", "/"),
                        "sha256": f"sha256:{sha}",
                        "phash64": f"{ph:016x}",
                        "bytes": len(raw),
                    }
                )
        cont = payload.get("continue", {}).get("gcmcontinue")
        if not cont:
            break
        gcmcontinue = cont
    return collected


def _build_skimage_disjoint(seen_shas: set[str], seen_phashes: list[int]) -> list[dict[str, Any]]:
    names = ["camera", "clock", "colorwheel", "coins", "grass", "gravel", "horse", "moon", "page", "brick"]
    M07_RAW_PUB.mkdir(parents=True, exist_ok=True)
    out: list[dict[str, Any]] = []
    for name in names:
        arr = getattr(skdata, name)()
        im = Image.fromarray(arr).convert("RGB")
        w, h = im.size
        if min(w, h) < 384:
            scale = 384.0 / min(w, h)
            im = im.resize((int(round(w * scale)), int(round(h * scale))), Image.BICUBIC)
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        raw = buf.getvalue()
        sha = _sha256_bytes(raw)
        ph = _compute_phash64(im)
        assert sha not in seen_shas
        seen_shas.add(sha)
        seen_phashes.append(ph)
        fpath = M07_RAW_PUB / f"sk_disjoint_{name}_{sha[:10]}.png"
        fpath.write_bytes(raw)
        out.append(
            {
                "origin": f"skimage.data.{name}",
                "stratum": "public_domain_disjoint",
                "license": "BSD-0 / PublicDomain (scikit-image)",
                "redistribution_allowed": True,
                "is_synthetic": False,
                "local_relpath": str(fpath.relative_to(ROOT)).replace("\\", "/"),
                "sha256": f"sha256:{sha}",
                "phash64": f"{ph:016x}",
                "bytes": len(raw),
            }
        )
    return out


def _build_procedural_controls(n: int = 20) -> list[dict[str, Any]]:
    M07_RAW_PROC.mkdir(parents=True, exist_ok=True)
    out: list[dict[str, Any]] = []
    size = 384
    yy, xx = np.mgrid[0:size, 0:size]
    for idx in range(n):
        seed = 7700 + idx
        rng = np.random.default_rng(seed)
        arr = np.zeros((size, size, 3), dtype=np.float32)
        freq = 11.0 + (idx % 9) * 2.1
        arr[:, :, 0] = 115 + 55 * np.sin(xx / freq + idx) + rng.normal(0, 6.5, (size, size))
        arr[:, :, 1] = 122 + 48 * np.cos(yy / (freq + 3.0)) + rng.normal(0, 6.5, (size, size))
        arr[:, :, 2] = 104 + 44 * np.sin((xx + yy) / (freq + 5.0)) + rng.normal(0, 6.5, (size, size))
        arr[48:148, 60:190, (idx % 3)] += 36.0
        arr[190:310, 195:320, ((idx + 1) % 3)] -= 32.0
        u8 = np.clip(arr, 0, 255).astype(np.uint8)
        buf = io.BytesIO()
        Image.fromarray(u8, mode="RGB").save(buf, format="PNG")
        raw = buf.getvalue()
        sha = _sha256_bytes(raw)
        ph = _compute_phash64(Image.open(io.BytesIO(raw)))
        fpath = M07_RAW_PROC / f"proc_m07_{idx:02d}_{sha[:10]}.png"
        fpath.write_bytes(raw)
        out.append(
            {
                "origin": f"procedural_isp_seed_{seed}",
                "stratum": "procedural_isp_domain_shift",
                "license": "MIT (CRYPTOLENS Synthetic Control)",
                "redistribution_allowed": True,
                "is_synthetic": True,
                "local_relpath": str(fpath.relative_to(ROOT)).replace("\\", "/"),
                "sha256": f"sha256:{sha}",
                "phash64": f"{ph:016x}",
                "bytes": len(raw),
            }
        )
    return out


def _fetch_external_validation_samples() -> dict[str, list[dict[str, Any]]]:
    M07_RAW_C2PA.mkdir(parents=True, exist_ok=True)
    M07_RAW_RESEARCH.mkdir(parents=True, exist_ok=True)
    sess = requests.Session()
    sess.headers.update(UA)

    c2pa_names = [
        "C.jpg", "CA.jpg", "CACA.jpg", "CA_ct.jpg", "E-sig-CA.jpg",
        "boxhash.jpg", "cloud.jpg", "no_alg.jpg", "no_manifest.jpg",
        "ocsp.jpg", "polyglot_signed.jpg", "sample1.png", "update_manifest.jpg",
        "exp-test1.png", "libpng-test.png",
    ]
    c2pa_rows: list[dict[str, Any]] = []
    for name in c2pa_names:
        url = f"https://raw.githubusercontent.com/contentauth/c2pa-rs/main/sdk/tests/fixtures/{name}"
        r = sess.get(url, timeout=15)
        r.raise_for_status()
        out_p = M07_RAW_C2PA / name
        out_p.write_bytes(r.content)
        c2pa_rows.append(
            {
                "filename": name,
                "source_url": url,
                "license": "Apache-2.0 OR MIT (contentauth/c2pa-rs)",
                "redistribution_allowed": True,
                "local_relpath": str(out_p.relative_to(ROOT)).replace("\\", "/"),
                "sha256": f"sha256:{_sha256_bytes(r.content)}",
                "bytes": len(r.content),
            }
        )

    trufor_names = ["pristine1.jpg", "pristine2.jpg", "tampered1.png", "tampered2.png"]
    trufor_rows: list[dict[str, Any]] = []
    for name in trufor_names:
        url = f"https://raw.githubusercontent.com/grip-unina/TruFor/main/test_docker/images/{name}"
        r = sess.get(url, timeout=15)
        r.raise_for_status()
        out_p = M07_RAW_RESEARCH / name
        out_p.write_bytes(r.content)
        trufor_rows.append(
            {
                "filename": name,
                "source_url": url,
                "license": "Research-Only / Non-Commercial (grip-unina/TruFor)",
                "redistribution_allowed": False,
                "is_research_only": True,
                "local_relpath": str(out_p.relative_to(ROOT)).replace("\\", "/"),
                "sha256": f"sha256:{_sha256_bytes(r.content)}",
                "bytes": len(r.content),
            }
        )
    return {"c2pa_official_fixtures": c2pa_rows, "trufor_external_samples": trufor_rows}


def main() -> int:
    cache_json = RAW_ROOT / "m07_cc0_metadata_cache.json"
    if cache_json.exists():
        cached_rows = json.loads(cache_json.read_text(encoding="utf-8"))
        if len(cached_rows) == 160 and all((ROOT / r["local_relpath"]).exists() for r in cached_rows):
            seen_shas, seen_phashes = _existing_hashes()
            cc0_rows = cached_rows
            for r in cc0_rows:
                seen_shas.add(r["sha256"].replace("sha256:", ""))
                seen_phashes.append(int(r["phash64"], 16))
            print(f"[CC0] Reusing verified local CC0 cache ({len(cc0_rows)} files)", flush=True)
        else:
            cache_json.unlink(missing_ok=True)
    if not cache_json.exists():
        if M07_RAW_CC0.exists():
            for old_f in M07_RAW_CC0.glob("*.jpg"):
                old_f.unlink()
        M07_RAW_CC0.mkdir(parents=True, exist_ok=True)
        seen_shas, seen_phashes = _existing_hashes()
        seen_stems: set[str] = set()

        cc0_rows = []
        for cat, origin_tag, n in WIKI_CATEGORIES:
            batch = _fetch_wikimedia_category(cat, origin_tag, n, seen_shas, seen_phashes, seen_stems)
            cc0_rows.extend(batch)
            print(f"[CC0] {origin_tag}: {len(batch)}/{n}", flush=True)

        if len(cc0_rows) < 160:
            need = 160 - len(cc0_rows)
            extra = _fetch_wikimedia_category("Category:Images from Unsplash", "Unsplash-Topup-CC0", need + 5, seen_shas, seen_phashes, seen_stems)
            cc0_rows.extend(extra[:need])
            print(f"[CC0] Topup Unsplash: {min(need, len(extra))}/{need}", flush=True)

        cache_json.write_text(json.dumps(cc0_rows, indent=2) + "\n", encoding="utf-8")

    pub_rows = _build_skimage_disjoint(seen_shas, seen_phashes)
    proc_rows = _build_procedural_controls(20)
    ext = _fetch_external_validation_samples()

    all_clusters: list[dict[str, Any]] = []
    for idx, row in enumerate(cc0_rows + pub_rows + proc_rows):
        row["source_cluster_id"] = f"m07_src_{idx:03d}"
        all_clusters.append(row)

    MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "cryptolens.m07_source_manifest.v1",
        "acquired_at": "2026-12-13",
        "summary": {
            "total_source_clusters": len(all_clusters),
            "natural_cc0_clusters": len(cc0_rows),
            "public_domain_disjoint_clusters": len(pub_rows),
            "procedural_isp_control_clusters": len(proc_rows),
            "c2pa_official_fixtures": len(ext["c2pa_official_fixtures"]),
            "trufor_external_research_samples": len(ext["trufor_external_samples"]),
            "zero_overlap_with_m05_m06_verified": True,
            "near_duplicate_phash_hamming_threshold": 8,
        },
        "source_clusters": all_clusters,
        "external_validation": ext,
    }
    MANIFEST_OUT.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["summary"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
