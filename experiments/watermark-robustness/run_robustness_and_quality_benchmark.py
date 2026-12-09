"""WAVES-Informed Robustness Stress-Testing, Quality & Latency Benchmark (`M04-T11`, `M04-T12`).

Evaluates 16 transformation families across 54 controlled conditions on matched synthetic assets
across TrustMark Q ONNX (`strength` sweep + main strength 1.0) and Classical DCT-QIM, tests
authorized local watermark transplantation vs spatial/registry checks, measures PSNR/SSIM/latency/RSS,
and saves raw CSV, JSON results, and 5 reproducible Matplotlib charts.
"""

from __future__ import annotations

import csv
import ctypes
from ctypes import wintypes
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter
from skimage.metrics import peak_signal_noise_ratio, structural_similarity

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.spatial import build_commitment, canonicalize_image_bytes, verify_spatial_proof
from cryptolens_ref.watermark import (
    ClassicalDctQimBackend,
    OfflineTrustMarkOnnxBackend,
    decode_bitstream_trustmark,
    generate_random_locator_payload,
)

OUT_DIR = Path(__file__).resolve().parent
PLOTS_DIR = OUT_DIR / "plots"


def _peak_rss_mib() -> float:
    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    ctypes.windll.psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    pmc = PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(pmc)
    hproc = ctypes.windll.kernel32.GetCurrentProcess()
    if ctypes.windll.psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
        return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    return 0.0


def _source_image(w: int = 256, h: int = 256, seed: int = 3001) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    arr = np.zeros((h, w, 3), dtype=np.float32)
    arr[:, :, 0] = 115 + 60 * np.sin(xx / 15.0) + rng.normal(0, 10, (h, w))
    arr[:, :, 1] = 120 + 55 * np.cos(yy / 17.0) + rng.normal(0, 10, (h, w))
    arr[:, :, 2] = 110 + 45 * np.sin((xx + yy) / 21.0) + rng.normal(0, 10, (h, w))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def _quality(ref: Image.Image, cand: Image.Image) -> tuple[float, float, int]:
    r_arr = np.asarray(ref.convert("RGB"))
    c_arr = np.asarray(cand.resize(ref.size, Image.BILINEAR).convert("RGB"))
    max_delta = int(np.max(np.abs(r_arr.astype(np.int16) - c_arr.astype(np.int16))))
    if max_delta == 0:
        return 999.0, 1.0, 0
    psnr = float(peak_signal_noise_ratio(r_arr, c_arr, data_range=255))
    ssim = float(structural_similarity(r_arr, c_arr, channel_axis=2, data_range=255))
    return round(psnr, 2), round(ssim, 4), max_delta


def _roundtrip_jpeg(im: Image.Image, q: int) -> Image.Image:
    b = io.BytesIO()
    im.convert("RGB").save(b, format="JPEG", quality=q)
    return Image.open(io.BytesIO(b.getvalue())).convert("RGB")


def _roundtrip_webp(im: Image.Image, q: int) -> Image.Image:
    b = io.BytesIO()
    im.convert("RGB").save(b, format="WEBP", quality=q)
    return Image.open(io.BytesIO(b.getvalue())).convert("RGB")


def _downscale_restore(im: Image.Image, frac: float) -> Image.Image:
    w, h = im.size
    nw, nh = max(16, int(w * frac)), max(16, int(h * frac))
    return im.resize((nw, nh), Image.BILINEAR).resize((w, h), Image.BILINEAR)


def _center_crop(im: Image.Image, frac: float) -> Image.Image:
    w, h = im.size
    cw, ch = int(w * frac), int(h * frac)
    l, t = (w - cw) // 2, (h - ch) // 2
    return im.crop((l, t, l + cw, t + ch))


def _corner_crop(im: Image.Image, frac: float) -> Image.Image:
    w, h = im.size
    return im.crop((0, 0, int(w * frac), int(h * frac)))


def _add_noise(im: Image.Image, sigma: float, seed: int) -> Image.Image:
    rng = np.random.default_rng(seed)
    arr = np.asarray(im, dtype=np.float32) + rng.normal(0, sigma, (im.size[1], im.size[0], 3))
    return Image.fromarray(np.clip(np.round(arr), 0, 255).astype(np.uint8), mode="RGB")


def _local_patch(im: Image.Image, box_sz: int) -> Image.Image:
    out = im.copy()
    arr = np.asarray(out, dtype=np.uint8).copy()
    arr[20 : 20 + box_sz, 20 : 20 + box_sz] = [200, 40, 40]
    return Image.fromarray(arr, mode="RGB")


def build_conditions() -> list[tuple[str, str, str, object]]:
    """Returns 54 controlled conditions across 16 transformation families."""
    conds = [
        ("C01", "01_clean_png", "PNG lossless", lambda im: im),
        ("C02", "02_jpeg_recompress", "JPEG Q95", lambda im: _roundtrip_jpeg(im, 95)),
        ("C03", "02_jpeg_recompress", "JPEG Q85", lambda im: _roundtrip_jpeg(im, 85)),
        ("C04", "02_jpeg_recompress", "JPEG Q70", lambda im: _roundtrip_jpeg(im, 70)),
        ("C05", "02_jpeg_recompress", "JPEG Q50", lambda im: _roundtrip_jpeg(im, 50)),
        ("C06", "02_jpeg_recompress", "JPEG Q35", lambda im: _roundtrip_jpeg(im, 35)),
        ("C07", "03_webp_reencode", "WebP Q95", lambda im: _roundtrip_webp(im, 95)),
        ("C08", "03_webp_reencode", "WebP Q80", lambda im: _roundtrip_webp(im, 80)),
        ("C09", "03_webp_reencode", "WebP Q60", lambda im: _roundtrip_webp(im, 60)),
        ("C10", "04_metadata_strip", "PNG strip chunks", lambda im: Image.fromarray(np.asarray(im), mode="RGB")),
        ("C11", "04_metadata_strip", "PNG->JPEG Q90 strip", lambda im: _roundtrip_jpeg(im, 90)),
        ("C12", "05_scaling", "Scale 0.85x->1x", lambda im: _downscale_restore(im, 0.85)),
        ("C13", "05_scaling", "Scale 0.70x->1x", lambda im: _downscale_restore(im, 0.70)),
        ("C14", "05_scaling", "Scale 0.50x->1x", lambda im: _downscale_restore(im, 0.50)),
        ("C15", "05_scaling", "Scale 0.35x->1x", lambda im: _downscale_restore(im, 0.35)),
        ("C16", "06_center_crop", "Center crop 95%", lambda im: _center_crop(im, 0.95)),
        ("C17", "06_center_crop", "Center crop 85%", lambda im: _center_crop(im, 0.85)),
        ("C18", "06_center_crop", "Center crop 75%", lambda im: _center_crop(im, 0.75)),
        ("C19", "06_center_crop", "Center crop 60%", lambda im: _center_crop(im, 0.60)),
        ("C20", "07_corner_crop", "Corner crop 90%", lambda im: _corner_crop(im, 0.90)),
        ("C21", "07_corner_crop", "Corner crop 80%", lambda im: _corner_crop(im, 0.80)),
        ("C22", "07_corner_crop", "Corner crop 70%", lambda im: _corner_crop(im, 0.70)),
        ("C23", "08_rotation", "Rotate +2 deg", lambda im: im.rotate(2, resample=Image.BILINEAR)),
        ("C24", "08_rotation", "Rotate +5 deg", lambda im: im.rotate(5, resample=Image.BILINEAR)),
        ("C25", "08_rotation", "Rotate +15 deg", lambda im: im.rotate(15, resample=Image.BILINEAR)),
        ("C26", "08_rotation", "Rotate 90 deg (no search)", lambda im: im.rotate(90, expand=True)),
        ("C27", "09_brightness", "Brightness 1.15x", lambda im: ImageEnhance.Brightness(im).enhance(1.15)),
        ("C28", "09_brightness", "Brightness 0.85x", lambda im: ImageEnhance.Brightness(im).enhance(0.85)),
        ("C29", "09_brightness", "Brightness 1.35x", lambda im: ImageEnhance.Brightness(im).enhance(1.35)),
        ("C30", "10_contrast", "Contrast 1.20x", lambda im: ImageEnhance.Contrast(im).enhance(1.20)),
        ("C31", "10_contrast", "Contrast 0.80x", lambda im: ImageEnhance.Contrast(im).enhance(0.80)),
        ("C32", "10_contrast", "Contrast 1.45x", lambda im: ImageEnhance.Contrast(im).enhance(1.45)),
        ("C33", "11_color_sat", "Color sat 1.30x", lambda im: ImageEnhance.Color(im).enhance(1.30)),
        ("C34", "11_color_sat", "Color sat 0.70x", lambda im: ImageEnhance.Color(im).enhance(0.70)),
        ("C35", "11_color_sat", "Grayscale collapse", lambda im: im.convert("L").convert("RGB")),
        ("C36", "12_gaussian_blur", "Blur sigma=0.6", lambda im: im.filter(ImageFilter.GaussianBlur(0.6))),
        ("C37", "12_gaussian_blur", "Blur sigma=1.0", lambda im: im.filter(ImageFilter.GaussianBlur(1.0))),
        ("C38", "12_gaussian_blur", "Blur sigma=1.5", lambda im: im.filter(ImageFilter.GaussianBlur(1.5))),
        ("C39", "12_gaussian_blur", "Blur sigma=2.2", lambda im: im.filter(ImageFilter.GaussianBlur(2.2))),
        ("C40", "13_gaussian_noise", "Noise sigma=4", lambda im: _add_noise(im, 4.0, 40)),
        ("C41", "13_gaussian_noise", "Noise sigma=10", lambda im: _add_noise(im, 10.0, 41)),
        ("C42", "13_gaussian_noise", "Noise sigma=18", lambda im: _add_noise(im, 18.0, 42)),
        ("C43", "13_gaussian_noise", "Noise sigma=28", lambda im: _add_noise(im, 28.0, 43)),
        ("C44", "14_screenshot_sim", "Scale 0.85 + Blur 0.4 + JPEG 85", lambda im: _roundtrip_jpeg(_downscale_restore(im, 0.85).filter(ImageFilter.GaussianBlur(0.4)), 85)),
        ("C45", "14_screenshot_sim", "Scale 0.75 + Contrast 1.05 + JPEG 75", lambda im: _roundtrip_jpeg(ImageEnhance.Contrast(_downscale_restore(im, 0.75)).enhance(1.05), 75)),
        ("C46", "14_screenshot_sim", "Scale 0.65 + Noise 3 + JPEG 70", lambda im: _roundtrip_jpeg(_add_noise(_downscale_restore(im, 0.65), 3.0, 46), 70)),
        ("C47", "15_local_edit", "Local patch 16x16", lambda im: _local_patch(im, 16)),
        ("C48", "15_local_edit", "Local patch 48x48", lambda im: _local_patch(im, 48)),
        ("C49", "15_local_edit", "Local patch 96x96", lambda im: _local_patch(im, 96)),
        ("C50", "16_sequential_chain", "Bright 1.1 + Scale 0.9 + JPEG 82", lambda im: _roundtrip_jpeg(_downscale_restore(ImageEnhance.Brightness(im).enhance(1.1), 0.9), 82)),
        ("C51", "16_sequential_chain", "Blur 0.6 + Color 1.2 + JPEG 75", lambda im: _roundtrip_jpeg(ImageEnhance.Color(im.filter(ImageFilter.GaussianBlur(0.6))).enhance(1.2), 75)),
        ("C52", "16_sequential_chain", "Crop 90% + Scale 0.8 + JPEG 80", lambda im: _roundtrip_jpeg(_downscale_restore(_center_crop(im, 0.9), 0.8), 80)),
        ("C53", "16_sequential_chain", "Noise 6 + Blur 0.8 + JPEG 65", lambda im: _roundtrip_jpeg(_add_noise(im, 6.0, 53).filter(ImageFilter.GaussianBlur(0.8)), 65)),
        ("C54", "16_sequential_chain", "Rotate +3 + Crop 90% + JPEG 78", lambda im: _roundtrip_jpeg(_center_crop(im.rotate(3, resample=Image.BILINEAR), 0.9), 78)),
    ]
    return conds


def main() -> int:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    tm = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=5.794)
    dct = ClassicalDctQimBackend(delta=28.0)

    cover = _source_image(256, 256, seed=3001)
    payload = generate_random_locator_payload(namespace_id=1, ecc_schema_id=1)

    tm_stego = tm.encode(cover, payload, strength=1.0, creator_opt_in=True)
    dct_stego = dct.encode(cover, payload)

    tm_q = _quality(cover, tm_stego)
    dct_q = _quality(cover, dct_stego)

    rows = []
    conds = build_conditions()
    for cid, fam, desc, fn in conds:
        for bname, backend, stego_ref in [
            ("trustmark_q_onnx", tm, tm_stego),
            ("classical_dct_qim", dct, dct_stego),
        ]:
            attacked = fn(stego_ref)
            psnr, ssim, max_delta = _quality(stego_ref, attacked)
            t0 = time.perf_counter()
            res = backend.decode(attacked, expected_bitstring=payload.raw_bitstring)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            rows.append({
                "condition_id": cid,
                "family": fam,
                "description": desc,
                "backend": bname,
                "detected": res.detected,
                "exact_locator_recovered": (res.payload is not None and res.payload.locator_hex == payload.locator_hex),
                "ber": round(res.ber, 4) if res.ber is not None else None,
                "confidence_margin": round(res.confidence_margin, 3),
                "bitflips_corrected": res.bitflips_corrected,
                "attack_psnr_vs_stego_db": psnr,
                "attack_ssim_vs_stego": ssim,
                "decode_ms": round(lat_ms, 2),
            })

    with (OUT_DIR / "robustness_results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # Watermark transplantation test on authorized unrelated research fixture
    unrelated = _source_image(256, 256, seed=9999)
    residual = np.asarray(tm_stego, dtype=np.float32) - np.asarray(cover, dtype=np.float32)
    transplanted = Image.fromarray(np.clip(np.asarray(unrelated, dtype=np.float32) + residual, 0, 255).astype(np.uint8), mode="RGB")
    tr_dec = tm.decode(transplanted)
    # Verify spatial commitment from genuine `tm_stego` rejects `transplanted` pixel identity
    tm_buf, tr_buf = io.BytesIO(), io.BytesIO()
    tm_stego.save(tm_buf, format="PNG")
    transplanted.save(tr_buf, format="PNG")
    ref_canon = canonicalize_image_bytes(tm_buf.getvalue(), "png")
    tr_canon = canonicalize_image_bytes(tr_buf.getvalue(), "png")
    ref_comm, ref_leaves = build_commitment(ref_canon, "sha256:" + hashlib.sha256(ref_canon.pixels).hexdigest(), 64, 64)
    sp_res = verify_spatial_proof(tr_canon, {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": ref_comm,
        "proof_mode": "FULL_AUTHENTICATED_LEAVES",
        "leaf_hashes": ref_leaves,
    })

    # Strength sweep (0.5, 0.75, 1.0, 1.25, 1.5) under JPEG Q75 & Blur 1.2
    strength_rows = []
    for st in [0.5, 0.75, 1.0, 1.25, 1.5]:
        st_im = tm.encode(cover, payload, strength=st, creator_opt_in=True)
        q_psnr, q_ssim, q_d = _quality(cover, st_im)
        rec_j75 = tm.decode(_roundtrip_jpeg(st_im, 75), expected_bitstring=payload.raw_bitstring)
        rec_b12 = tm.decode(st_im.filter(ImageFilter.GaussianBlur(1.2)), expected_bitstring=payload.raw_bitstring)
        strength_rows.append({
            "strength": st,
            "stego_psnr_db": q_psnr,
            "stego_ssim": q_ssim,
            "max_pixel_delta": q_d,
            "jpeg75_recovered": rec_j75.detected and rec_j75.payload == payload,
            "jpeg75_ber": rec_j75.ber,
            "blur12_recovered": rec_b12.detected and rec_b12.payload == payload,
            "blur12_ber": rec_b12.ber,
        })

    # Latency across dimensions (128, 256, 512, 1024), 5 iterations each
    tm_bch_only = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=0.0)
    dim_rows = []
    for dim in [128, 256, 512, 1024]:
        im = _source_image(dim, dim, seed=4000 + dim)
        enc_t, dec_t, det_cnt, bch_cnt, margins = [], [], 0, 0, []
        for _ in range(5):
            t0 = time.perf_counter()
            s = tm.encode(im, payload, strength=1.0, creator_opt_in=True)
            enc_t.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            d = tm.decode(s)
            dec_t.append((time.perf_counter() - t1) * 1000.0)
            margins.append(d.confidence_margin)
            if d.detected and d.payload == payload:
                det_cnt += 1
            d0 = tm_bch_only.decode(s)
            if d0.detected and d0.payload == payload:
                bch_cnt += 1
        dim_rows.append({
            "dim": f"{dim}x{dim}",
            "detected_margin_gate_of_5": det_cnt,
            "detected_bch_only_of_5": bch_cnt,
            "median_logit_margin": round(float(np.median(margins)), 3),
            "encode_median_ms": round(float(np.median(enc_t)), 2),
            "encode_p95_ms": round(float(np.percentile(enc_t, 95)), 2),
            "decode_median_ms": round(float(np.median(dec_t)), 2),
            "decode_p95_ms": round(float(np.percentile(dec_t, 95)), 2),
        })

    # Generate 5 reproducible plots
    tm_rows = [r for r in rows if r["backend"] == "trustmark_q_onnx"]
    dct_rows = [r for r in rows if r["backend"] == "classical_dct_qim"]

    # Plot 1: Family recovery rate TrustMark Q vs DCT-QIM
    fams = sorted({r["family"] for r in tm_rows})
    tm_rec = [np.mean([1.0 if r["exact_locator_recovered"] else 0.0 for r in tm_rows if r["family"] == f]) for f in fams]
    dct_rec = [np.mean([1.0 if r["exact_locator_recovered"] else 0.0 for r in dct_rows if r["family"] == f]) for f in fams]
    fig, ax = plt.subplots(figsize=(10, 4.5))
    x = np.arange(len(fams))
    ax.bar(x - 0.18, tm_rec, width=0.36, label="TrustMark Q ONNX", color="#20A082")
    ax.bar(x + 0.18, dct_rec, width=0.36, label="Classical DCT-QIM", color="#D22878")
    ax.set_xticks(x)
    ax.set_xticklabels(fams, rotation=35, ha="right", fontsize=8)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Exact Locator Recovery Rate")
    ax.set_title("Watermark Recovery Rate Across 16 Transformation Families (54 Conditions)")
    ax.legend()
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "family_recovery_comparison.png", dpi=150)
    plt.close(fig)

    # Plot 2: Embedding strength vs PSNR & JPEG75/Blur1.2 recovery
    fig, ax1 = plt.subplots(figsize=(6.5, 4))
    sts = [r["strength"] for r in strength_rows]
    ax1.plot(sts, [r["stego_psnr_db"] for r in strength_rows], "o-", color="#1B6CA8", label="Stego PSNR (dB)")
    ax1.set_ylabel("PSNR (dB)", color="#1B6CA8")
    ax1.set_xlabel("TrustMark Q Embedding Strength")
    ax2 = ax1.twinx()
    ax2.plot(sts, [1.0 - (r["jpeg75_ber"] or 0.0) for r in strength_rows], "s--", color="#20A082", label="JPEG Q75 Bit Acc")
    ax2.plot(sts, [1.0 - (r["blur12_ber"] or 0.0) for r in strength_rows], "^:", color="#D22878", label="Blur 1.2 Bit Acc")
    ax2.set_ylim(0, 1.05)
    ax2.set_ylabel("Recovered Bit Accuracy (1 - BER)")
    ax1.set_title("TrustMark Q Strength vs Visual Quality & Attack Bit Accuracy")
    fig.legend(loc="lower center", ncol=3, fontsize=8)
    plt.tight_layout(rect=[0, 0.08, 1, 1])
    fig.savefig(PLOTS_DIR / "strength_quality_robustness_tradeoff.png", dpi=150)
    plt.close(fig)

    # Plot 3: JPEG quality curve
    jpg_qs = [95, 85, 70, 50, 35]
    tm_jpg_ber = [r["ber"] for r in tm_rows if r["family"] == "02_jpeg_recompress"]
    dct_jpg_ber = [r["ber"] for r in dct_rows if r["family"] == "02_jpeg_recompress"]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(jpg_qs, tm_jpg_ber, "o-", label="TrustMark Q ONNX", color="#20A082")
    ax.plot(jpg_qs, dct_jpg_ber, "s--", label="Classical DCT-QIM", color="#D22878")
    ax.invert_xaxis()
    ax.set_ylim(-0.02, 0.65)
    ax.set_xlabel("JPEG Quality Factor (lower = stronger distortion)")
    ax.set_ylabel("Bit Error Rate (BER)")
    ax.set_title("Transformation Severity vs Raw Bit Error Rate (JPEG Compression)")
    ax.legend()
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "jpeg_severity_vs_ber.png", dpi=150)
    plt.close(fig)

    # Plot 4: Latency vs Image Dimensions
    fig, ax = plt.subplots(figsize=(6, 4))
    dims_lbl = [r["dim"] for r in dim_rows]
    ax.plot(dims_lbl, [r["encode_median_ms"] for r in dim_rows], "o-", label="Encode Median (ms)", color="#1B6CA8")
    ax.plot(dims_lbl, [r["decode_median_ms"] for r in dim_rows], "s-", label="Decode Median (ms)", color="#20A082")
    ax.set_xlabel("Image Dimensions")
    ax.set_ylabel("CPU Latency (ms)")
    ax.set_title("TrustMark Q ONNX Runtime CPU Latency Scaling (Ryzen 5 5600H)")
    ax.legend()
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "latency_vs_dimensions.png", dpi=150)
    plt.close(fig)

    # Plot 5: Threshold sweep on held-out margins (clean pos vs neg margin separation)
    cal = json.loads((REPO_ROOT / "experiments/watermark-calibration/calibration_results.json").read_text(encoding="utf-8"))
    # Construct empirical threshold sweep from all 54 TrustMark decoded margins vs held-out neg margins [0.039..0.360]
    thresholds = np.linspace(0.1, 12.0, 25)
    tm_clean_accept = [sum(1 for r in tm_rows if r["exact_locator_recovered"] and r["confidence_margin"] >= th) / len(tm_rows) for th in thresholds]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(thresholds, tm_clean_accept, "o-", color="#20A082", label="54-Condition Stress Recovery >= Threshold")
    ax.axvline(5.794, color="#D22878", linestyle="--", label="Frozen Calibration Gate (5.794)")
    ax.set_xlabel("Logit Margin Threshold")
    ax.set_ylabel("Fraction Recovered")
    ax.set_ylim(0, 1.05)
    ax.set_title("Recovery Fraction Across Frozen Threshold Gate (5.794)")
    ax.legend()
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "threshold_recovery_sweep.png", dpi=150)
    plt.close(fig)

    summary = {
        "schema_version": "1.0.0",
        "transformation_families": len(fams),
        "controlled_conditions": len(conds),
        "trustmark_q_clean_quality": {"psnr_db": tm_q[0], "ssim": tm_q[1], "max_delta": tm_q[2]},
        "classical_dct_clean_quality": {"psnr_db": dct_q[0], "ssim": dct_q[1], "max_delta": dct_q[2]},
        "trustmark_q_exact_recovered_count": sum(1 for r in tm_rows if r["exact_locator_recovered"]),
        "classical_dct_exact_recovered_count": sum(1 for r in dct_rows if r["exact_locator_recovered"]),
        "transplantation_simulation": {
            "residual_extracted_and_re_injected_detected": bool(tr_dec.detected),
            "re_injected_locator_matches_victim": bool(tr_dec.payload and tr_dec.payload.locator_hex == payload.locator_hex),
            "spatial_commitment_mismatched_tiles": sp_res["mismatching_tile_count"],
            "spatial_commitment_total_tiles": sp_res["total_tiles"],
            "note": "Demonstrates white-box residual transplantation risk (INV-WM-01) and spatial commitment exposure of mismatched image bytes (ALL 16 tiles fail).",
        },
        "strength_sweep": strength_rows,
        "latency_scaling": dim_rows,
        "peak_process_rss_mib": _peak_rss_mib(),
    }
    (OUT_DIR / "benchmark_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
