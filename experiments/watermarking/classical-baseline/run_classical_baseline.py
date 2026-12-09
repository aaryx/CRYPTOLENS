"""Classical 8x8 DCT-QIM baseline experimental matrix (`M04-T06`).

Evaluates PNG/JPEG formats, dimensions (`128x128`..`512x512`), low vs high texture,
grayscale `L`, distinct payloads, and fail-closed rejection on undersized inputs.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import time

import numpy as np
from PIL import Image
from skimage.metrics import peak_signal_noise_ratio, structural_similarity

import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.watermark import ClassicalDctQimBackend, encode_locator_payload

OUT_DIR = Path(__file__).resolve().parent


def make_texture(w: int, h: int, kind: str, seed: int) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    if kind == "low_texture":
        arr = np.full((h, w, 3), 128.0, dtype=np.float32) + rng.normal(0, 1.5, (h, w, 3))
    else:
        arr = np.zeros((h, w, 3), dtype=np.float32)
        arr[:, :, 0] = 120 + 55 * np.sin(xx / 14.0) + rng.normal(0, 10, (h, w))
        arr[:, :, 1] = 115 + 50 * np.cos(yy / 16.0) + rng.normal(0, 10, (h, w))
        arr[:, :, 2] = 130 + 40 * np.sin((xx + yy) / 20.0) + rng.normal(0, 10, (h, w))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def main() -> int:
    backend = ClassicalDctQimBackend(delta=28.0)
    results = []

    cases = [
        ("CB-01", "high_texture", 256, 256, "RGB", "PNG", "a1b2c3d4e5f6"),
        ("CB-02", "high_texture", 256, 256, "RGB", "JPEG_Q95", "a1b2c3d4e5f6"),
        ("CB-03", "low_texture", 256, 256, "RGB", "PNG", "112233445566"),
        ("CB-04", "high_texture", 128, 128, "RGB", "PNG", "0f1e2d3c4b5a"),
        ("CB-05", "high_texture", 512, 512, "RGB", "PNG", "998877665544"),
        ("CB-06", "high_texture", 256, 256, "L", "PNG", "fedcba987654"),
    ]

    for cid, tex, w, h, mode, fmt, hex_loc in cases:
        img = make_texture(w, h, tex, seed=hash(cid) & 0xFFFF)
        if mode == "L":
            img = img.convert("L")
        payload = encode_locator_payload(1, 1, hex_loc, ecc_schema_id=1)

        t0 = time.perf_counter()
        stego = backend.encode(img, payload)
        enc_ms = (time.perf_counter() - t0) * 1000.0

        buf = io.BytesIO()
        if fmt == "JPEG_Q95":
            stego.convert("RGB").save(buf, format="JPEG", quality=95)
        else:
            stego.save(buf, format="PNG")
        reloaded = Image.open(io.BytesIO(buf.getvalue()))

        t1 = time.perf_counter()
        dec = backend.decode(reloaded, expected_bitstring=payload.raw_bitstring)
        dec_ms = (time.perf_counter() - t1) * 1000.0

        orig_arr = np.asarray(img.convert("RGB"))
        wm_arr = np.asarray(reloaded.convert("RGB"))
        psnr = float(peak_signal_noise_ratio(orig_arr, wm_arr, data_range=255))
        ssim = float(structural_similarity(orig_arr, wm_arr, channel_axis=2, data_range=255))

        results.append({
            "case_id": cid,
            "texture": tex,
            "size": f"{w}x{h}",
            "mode": mode,
            "container": fmt,
            "detected": dec.detected,
            "exact_locator_match": (dec.payload is not None and dec.payload.locator_hex == hex_loc),
            "ber": dec.ber,
            "psnr_db": round(psnr, 2),
            "ssim": round(ssim, 4),
            "encode_ms": round(enc_ms, 2),
            "decode_ms": round(dec_ms, 2),
        })

    # Explicit unsupported small image (<64x64)
    small_rejected = False
    try:
        backend.encode(make_texture(32, 32, "high_texture", 7), encode_locator_payload(1, 1, "a1b2c3d4e5f6"))
    except ValueError:
        small_rejected = True

    summary = {
        "schema_version": "1.0.0",
        "baseline_algorithm": backend.algorithm,
        "small_dimension_rejected": small_rejected,
        "cases": results,
    }
    (OUT_DIR / "classical_baseline_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
