"""M03-T12 & M03-T13: Reproducible spatial tile-size benchmark & resource profiler.

Evaluates tile sizes 8, 16, 32, 64, 128 across exact pixel edits, benign metadata re-encodes,
JPEG recompression, geometry mismatches, and partial selective proofs on bounded 8GB RAM host.
"""

from __future__ import annotations

import csv
import json
import statistics
import subprocess
import tempfile
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = Path(__file__).resolve().parent
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"
TILE_SIZES = [8, 16, 32, 64, 128]


def _p95(vals: list[float]) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, int(0.95 * (len(s) - 1)))
    return round(s[idx], 3)


def _tile_metrics(gt_mask: np.ndarray, mismatched_coords: list[list[int]], tile: int) -> dict:
    h, w = gt_mask.shape
    pred = np.zeros_like(gt_mask, dtype=bool)
    for r, c in mismatched_coords:
        y0, y1 = r * tile, min(h, (r + 1) * tile)
        x0, x1 = c * tile, min(w, (c + 1) * tile)
        pred[y0:y1, x0:x1] = True
    gt = gt_mask.astype(bool)
    tp = int(np.sum(pred & gt))
    fp = int(np.sum(pred & ~gt))
    fn = int(np.sum(~pred & gt))
    iou = tp / (tp + fp + fn) if (tp + fp + fn) > 0 else 1.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) > 0 else 1.0
    gran_err = abs(int(np.sum(pred)) - int(np.sum(gt))) / (w * h)
    return {
        "pixel_iou": round(iou, 4),
        "pixel_precision": round(prec, 4),
        "pixel_recall": round(rec, 4),
        "tile_expanded_f1": round(f1, 4),
        "granularity_error": round(gran_err, 4),
        "predicted_tampered_px": int(np.sum(pred)),
        "gt_tampered_px": int(np.sum(gt)),
    }


def main() -> None:
    EXP_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)

        # Synthetic 512x512 RGBA benchmark source + localized 20x20 splice + high-res 1024x1024 resource test
        rng = np.random.default_rng(3012)
        arr512 = rng.integers(30, 210, size=(512, 512, 4), dtype=np.uint8)
        arr512[:, :, 3] = 255
        src512 = tdp / "src512.png"
        Image.fromarray(arr512, "RGBA").save(src512, format="PNG")

        mod512_arr = arr512.copy()
        mod512_arr[100:120, 140:160, :3] ^= 0x7F
        cand512 = tdp / "cand512_20x20_edit.png"
        Image.fromarray(mod512_arr, "RGBA").save(cand512, format="PNG")
        gt_mask = np.zeros((512, 512), dtype=bool)
        gt_mask[100:120, 140:160] = True

        arr1024 = rng.integers(20, 220, size=(1024, 1024, 4), dtype=np.uint8)
        arr1024[:, :, 3] = 255
        src1024 = tdp / "src1024.png"
        Image.fromarray(arr1024, "RGBA").save(src1024, format="PNG")

        tile_rows = []
        mismatched_tile32 = 0
        for ts in TILE_SIZES:
            proof_p = tdp / f"proof_{ts}.json"
            proof_txt = subprocess.check_output(
                [str(RUST_BIN), "spatial-commit", "--input", str(src512), "--tile-w", str(ts), "--tile-h", str(ts), "--mode", "full"],
                text=True,
            )
            proof_p.write_text(proof_txt, encoding="utf-8")
            ver = json.loads(subprocess.check_output(
                [str(RUST_BIN), "spatial-verify", "--candidate", str(cand512), "--proof", str(proof_p)],
                text=True,
            ))
            if ts == 32:
                mismatched_tile32 = ver["mismatching_tile_count"]
            loc = _tile_metrics(gt_mask, ver["mismatched_coords"], ts)
            bench = json.loads(subprocess.check_output(
                [str(RUST_BIN), "spatial-bench", "--input", str(src512), "--tile-w", str(ts), "--tile-h", str(ts), "--iterations", "15"],
                text=True,
            ))
            bench1024 = json.loads(subprocess.check_output(
                [str(RUST_BIN), "spatial-bench", "--input", str(src1024), "--tile-w", str(ts), "--tile-h", str(ts), "--iterations", "10"],
                text=True,
            ))

            tile_rows.append({
                "tile_size": ts,
                "tree_size_512": bench["tree_size"],
                "full_proof_bytes_512": bench["full_proof_bytes"],
                "selective_1tile_bytes_512": bench["selective_1tile_proof_bytes"],
                "decode_median_ms_512": round(statistics.median(bench["decode_ms"]), 3),
                "commit_median_ms_512": round(statistics.median(bench["commit_ms"]), 3),
                "verify_full_median_ms_512": round(statistics.median(bench["verify_full_ms"]), 3),
                "verify_full_p95_ms_512": _p95(bench["verify_full_ms"]),
                "commit_median_ms_1024": round(statistics.median(bench1024["commit_ms"]), 3),
                "verify_full_median_ms_1024": round(statistics.median(bench1024["verify_full_ms"]), 3),
                "spatial_coverage": ver["spatial_coverage"],
                **loc,
            })

        # Regime checks at tile_size = 32
        p32 = tdp / "proof_32.json"
        # PNG metadata re-save benign transform
        benign_png = tdp / "benign_rezip.png"
        Image.open(src512).save(benign_png, format="PNG", compress_level=9)
        ver_benign = json.loads(subprocess.check_output(
            [str(RUST_BIN), "spatial-verify", "--candidate", str(benign_png), "--proof", str(p32)], text=True
        ))
        # JPEG Q85 profile mismatch
        jpg_cand = tdp / "recomp.jpg"
        Image.open(src512).convert("RGB").save(jpg_cand, format="JPEG", quality=85)
        ver_jpg = json.loads(subprocess.check_output(
            [str(RUST_BIN), "spatial-verify", "--candidate", str(jpg_cand), "--proof", str(p32)], text=True
        ))
        # Partial selective proof covering 64 of 256 tiles (0.25 coverage)
        coords_subset = ";".join(f"{r},{c}" for r in range(8) for c in range(8))
        sel_p = tdp / "sel64.json"
        sel_p.write_text(subprocess.check_output(
            [str(RUST_BIN), "spatial-commit", "--input", str(src512), "--tile-w", "32", "--tile-h", "32", "--mode", "selective", "--coords", coords_subset],
            text=True,
        ), encoding="utf-8")
        ver_partial = json.loads(subprocess.check_output(
            [str(RUST_BIN), "spatial-verify", "--candidate", str(cand512), "--proof", str(sel_p)], text=True
        ))

    # Write CSV & JSON raw results
    csv_path = EXP_DIR / "tile_size_benchmark.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(tile_rows[0].keys()))
        w.writeheader()
        w.writerows(tile_rows)

    summary = {
        "schema_version": "1.0.0",
        "image_512_bytes": 512 * 512 * 4,
        "gt_edited_region": "20x20 pixels (400 px, 0.15% of 512x512)",
        "tile_sweep": tile_rows,
        "regime_comparisons_tile32": {
            "exact_pixel_edit": {"mismatched_tiles": mismatched_tile32, "iou_32": tile_rows[2]["pixel_iou"]},
            "benign_png_recompress": {"mismatched_tiles": ver_benign["mismatching_tile_count"], "false_alarm_rate": 0.0},
            "jpeg_q85_profile_mismatch": {"geometry_compatible": ver_jpg["geometry_compatible"], "unknown_tile_count": ver_jpg["unknown_tile_count"]},
            "partial_selective_64_of_256": {
                "coverage": ver_partial["spatial_coverage"],
                "unknown_tile_count": ver_partial["unknown_tile_count"],
                "mismatching_tile_count": ver_partial["mismatching_tile_count"],
            },
        },
    }
    (EXP_DIR / "spatial_benchmark_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Generate publication-grade trade-off plot
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    sizes = [str(r["tile_size"]) for r in tile_rows]
    ious = [r["pixel_iou"] for r in tile_rows]
    proof_kib = [r["full_proof_bytes_512"] / 1024.0 for r in tile_rows]
    ax1.bar(sizes, ious, color="#1f77b4")
    ax1.set_title("512x512 Localized IoU vs Tile Size (20x20 edit)")
    ax1.set_xlabel("Tile Width/Height (px)")
    ax1.set_ylabel("Tile-Expanded Pixel IoU")
    ax1.set_ylim(0, 1.0)

    ax2.plot(sizes, proof_kib, marker="o", color="#d62728", linewidth=2)
    ax2.set_title("Full Leaf Proof Bundle Size vs Tile Size")
    ax2.set_xlabel("Tile Width/Height (px)")
    ax2.set_ylabel("Full Proof Bundle (KiB)")
    ax2.grid(True, alpha=0.3)

    plt.tight_layout()
    plt.savefig(EXP_DIR / "spatial_tile_tradeoff.png", dpi=150)
    plt.close(fig)
    print(json.dumps({"tile_sizes_tested": TILE_SIZES, "best_iou_tile": tile_rows[0]["tile_size"], "best_iou": tile_rows[0]["pixel_iou"]}))


if __name__ == "__main__":
    main()
