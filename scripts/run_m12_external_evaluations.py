"""M12-T12 / T15 / T16 / T17: External validation benchmark runner for Mission 12 (ATLAS).

Supports running tracks cleanly:
  --tracks E1 E4 E3 E2
Uses ONLY frozen Mission 07/09 thresholds and zero post-hoc threshold peeking.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import datetime as dt
import hashlib
import io
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import time
from typing import Any

import numpy as np
from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "analysis"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.video import analyze_video_local, compute_temporal_iou
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, encode_locator_payload
from rare_event_stats import clopper_pearson_ci, cluster_paired_wilcoxon, holm_bonferroni_adjust

MANIFEST_PATH = ROOT / "datasets" / "mission-12" / "external-benchmark-manifest.json"
VIDEO_CA_CERT = ROOT / "datasets" / "mission-12" / "corpus_test_ca.crt"
FROZEN_CAL_PATH = ROOT / "experiments" / "forensics-benchmark" / "frozen_calibration_m06_v2.json"
MODEL_LOCK_PATH = ROOT / "models" / "model-lock.json"
OUT_DIR = ROOT / "experiments" / "mission-12"
CLI_PRODUCT = ROOT / "target" / "release" / ("cryptolens.exe" if sys.platform == "win32" else "cryptolens")

# Frozen thresholds per M12-T07 protocol lock (zero tuning)
FROZEN_PASSIVE_THRESH = 0.61
FROZEN_PIXEL_THRESH = 0.50
FROZEN_TRUSTMARK_LOGIT_THRESH = 5.794


def _win32_process_memory_mb() -> dict[str, Any]:
    if sys.platform != "win32":
        return {"platform": sys.platform, "working_set_mb": None, "peak_working_set_mb": None, "private_bytes_mb": None}

    class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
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
            ("PrivateUsage", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    handle = k32.GetCurrentProcess()
    pmc = PROCESS_MEMORY_COUNTERS_EX()
    pmc.cb = ctypes.sizeof(pmc)
    ok = psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb)
    if not ok:
        return {"platform": "win32_error"}
    mib = 1024 * 1024
    return {
        "platform": "win32_K32GetProcessMemoryInfo",
        "working_set_mb": round(pmc.WorkingSetSize / mib, 3),
        "peak_working_set_mb": round(pmc.PeakWorkingSetSize / mib, 3),
        "private_bytes_mb": round(pmc.PrivateUsage / mib, 3),
    }


def _apply_frozen_logit_temp(raw_score: float, inv_temp: float, bias: float) -> float:
    p = min(max(float(raw_score), 1e-6), 1.0 - 1e-6)
    logit = math.log(p / (1.0 - p))
    z = inv_temp * logit + bias
    return 1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, z))))


def _auroc_binary(y_true: list[int], y_score: list[float]) -> float:
    pairs = sorted(zip(y_score, y_true), key=lambda t: t[0])
    n_pos = sum(y_true)
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    ranks = []
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks.append((avg_rank, pairs[k][1]))
        i = j
    sum_pos_ranks = sum(r for r, y in ranks if y == 1)
    return float((sum_pos_ranks - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def _ece_brier(probs: list[float], labels: list[int], n_bins: int = 10) -> tuple[float, float]:
    p = np.asarray(probs, dtype=np.float64)
    y = np.asarray(labels, dtype=np.float64)
    brier = float(np.mean((p - y) ** 2))
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(p)
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (p >= lo) & (p < hi if hi < 1.0 else p <= hi)
        if np.any(mask):
            ece += (float(np.sum(mask)) / n) * abs(float(np.mean(y[mask])) - float(np.mean(p[mask])))
    return round(ece, 6), round(brier, 6)


def run_track_e1(manifest: dict[str, Any]) -> dict[str, Any]:
    fixtures = manifest["E1_c2pa_official_fixtures"]
    rows = []
    summary_counts: dict[str, int] = {}
    for item in fixtures:
        fpath = ROOT / item["path"]
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(CLI_PRODUCT), "verify", str(fpath), "--profile", "fast", "--json"],
            shell=False, capture_output=True, text=True, timeout=30,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        summary = "UNKNOWN"
        error_code = None
        parsed_ok = False
        prov_details: dict[str, Any] = {}
        raw_out = proc.stdout.strip() or proc.stderr.strip()
        if raw_out:
            try:
                doc = json.loads(raw_out)
                parsed_ok = True
                sum_obj = doc.get("summary") or {}
                cp_obj = doc.get("cryptographic_provenance") or {}
                summary = sum_obj.get("verdict_class") or doc.get("error_code") or f"exit_{proc.returncode}"
                error_code = doc.get("error_code")
                prov_details = {
                    "manifest_present": cp_obj.get("manifest_present"),
                    "claim_signature_valid": cp_obj.get("claim_signature_valid"),
                    "trust_state": cp_obj.get("trust_state"),
                    "content_binding_status": cp_obj.get("content_binding_status"),
                    "failed_ingredient_count": cp_obj.get("failed_ingredient_count"),
                }
            except Exception:
                summary = f"CLI_REJECT_EXIT_{proc.returncode}"
                error_code = raw_out.splitlines()[0][:120]
        else:
            summary = f"EMPTY_EXIT_{proc.returncode}"
        summary_counts[summary] = summary_counts.get(summary, 0) + 1
        rows.append({
            "filename": item["filename"],
            "ext": item["ext"],
            "size_bytes": item["size_bytes"],
            "exit_code": proc.returncode,
            "latency_ms": ms,
            "json_valid": parsed_ok,
            "summary": summary,
            "error_code": error_code,
            "provenance": prov_details,
        })
        print(f"[E1] {item['filename']:34s} exit={proc.returncode} {ms:6.1f}ms summary={summary}", flush=True)

    out = {
        "schema_version": "cryptolens.m12_e1_c2pa_interop.v1",
        "total_fixtures": len(rows),
        "cli_binary": str(CLI_PRODUCT.relative_to(ROOT)).replace("\\", "/"),
        "offline_strict": True,
        "summary_distribution": summary_counts,
        "fixtures": rows,
    }
    (OUT_DIR / "e1_c2pa_interop_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def run_track_e4() -> dict[str, Any]:
    backend = OfflineTrustMarkOnnxBackend.from_lockfile(MODEL_LOCK_PATH, ROOT, logit_margin_threshold=FROZEN_TRUSTMARK_LOGIT_THRESH)
    cc0_dir = ROOT / "data" / "raw" / "m07_natural_cc0"
    all_imgs = sorted(p for p in cc0_dir.glob("*") if p.is_file() and p.suffix.lower() in {".jpg", ".jpeg", ".png"})
    assert len(all_imgs) >= 150, f"Expected >=150 natural CC0 images in {cc0_dir}, got {len(all_imgs)}"
    embed_sources = all_imgs[120:150]
    neg_controls = all_imgs[90:120]

    # Negative controls: 30 unwatermarked images at frozen threshold 5.794
    neg_fp = 0
    neg_margins = []
    for p in neg_controls:
        with Image.open(p) as im:
            res = backend.decode(im.convert("RGB"))
            neg_margins.append(round(float(res.confidence_margin), 4))
            if res.detected:
                neg_fp += 1

    regimes = ["clean", "jpeg_q75", "jpeg_q50", "resize_75pct", "resize_1024px", "crop_center_50pct", "gaussian_blur_1.5"]
    regime_stats: dict[str, list[dict[str, Any]]] = {r: [] for r in regimes}
    psnr_list, ssim_list, enc_ms_list, dec_ms_list = [], [], [], []

    for i, src_p in enumerate(embed_sources):
        with Image.open(src_p) as im:
            orig = im.convert("RGB")
            # Resize overly large originals cleanly to max 768px side for bounded runtime matching typical M04/M10 workflow
            orig.thumbnail((768, 768), Image.Resampling.LANCZOS)
            w, h = orig.size
            loc_hex = f"c120{i:08x}"
            payload = encode_locator_payload(1, 1, loc_hex, 1)
            t0 = time.perf_counter()
            wm_img = backend.encode(orig, payload, strength=1.0, creator_opt_in=True)
            enc_ms_list.append((time.perf_counter() - t0) * 1000.0)

            arr_o = np.asarray(orig, dtype=np.float64)
            arr_w = np.asarray(wm_img, dtype=np.float64)
            mse = float(np.mean((arr_o - arr_w) ** 2))
            psnr = 10.0 * math.log10((255.0 ** 2) / max(mse, 1e-12))
            psnr_list.append(psnr)
            # Lightweight SSIM proxy across grayscale luminance for speed + consistency
            mu_x, mu_y = arr_o.mean(), arr_w.mean()
            sig_x2, sig_y2 = arr_o.var(), arr_w.var()
            sig_xy = float(np.mean((arr_o - mu_x) * (arr_w - mu_y)))
            c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
            ssim = ((2 * mu_x * mu_y + c1) * (2 * sig_xy + c2)) / ((mu_x ** 2 + mu_y ** 2 + c1) * (sig_x2 + sig_y2 + c2))
            ssim_list.append(ssim)

            variants = {
                "clean": wm_img,
                "jpeg_q75": None,
                "jpeg_q50": None,
                "resize_75pct": wm_img.resize((max(32, int(w * 0.75)), max(32, int(h * 0.75))), Image.Resampling.BILINEAR),
                "resize_1024px": wm_img.resize((1024, 1024), Image.Resampling.BICUBIC),
                "crop_center_50pct": wm_img.crop((w // 4, h // 4, (3 * w) // 4, (3 * h) // 4)),
                "gaussian_blur_1.5": wm_img.filter(ImageFilter.GaussianBlur(radius=1.5)),
            }
            for q_name, q_val in [("jpeg_q75", 75), ("jpeg_q50", 50)]:
                buf = io.BytesIO()
                wm_img.save(buf, format="JPEG", quality=q_val)
                buf.seek(0)
                with Image.open(buf) as jim:
                    variants[q_name] = jim.convert("RGB")

            for reg in regimes:
                td0 = time.perf_counter()
                dec = backend.decode(variants[reg], expected_bitstring=payload.raw_bitstring)
                dec_ms_list.append((time.perf_counter() - td0) * 1000.0)
                exact = bool(dec.detected and dec.payload is not None and dec.payload.locator_hex == loc_hex)
                regime_stats[reg].append({
                    "detected": bool(dec.detected),
                    "exact_locator_match": exact,
                    "margin": float(dec.confidence_margin),
                    "ber": float(dec.ber) if dec.ber is not None else None,
                    "bitflips": int(dec.bitflips_corrected),
                })

    rng = np.random.default_rng(20261215)
    summary_by_regime = {}
    for reg in regimes:
        rows_r = regime_stats[reg]
        hits = [1 if x["exact_locator_match"] else 0 for x in rows_r]
        det_hits = [1 if x["detected"] else 0 for x in rows_r]
        boots = [float(np.mean(rng.choice(hits, size=len(hits), replace=True))) for _ in range(2000)]
        bers = [x["ber"] for x in rows_r if x["ber"] is not None]
        margins = [x["margin"] for x in rows_r]
        summary_by_regime[reg] = {
            "n": len(rows_r),
            "detection_rate": round(sum(det_hits) / len(rows_r), 4),
            "exact_locator_recovery_rate": round(sum(hits) / len(rows_r), 4),
            "exact_recovery_boot_95_ci": [round(float(np.percentile(boots, 2.5)), 4), round(float(np.percentile(boots, 97.5)), 4)],
            "exact_recovery_clopper_95_ci": [round(float(v), 4) for v in clopper_pearson_ci(sum(hits), len(rows_r))],
            "mean_margin": round(float(np.mean(margins)), 4),
            "mean_ber": round(float(np.mean(bers)), 5) if bers else None,
        }
        print(f"[E4] {reg:18s} rec={summary_by_regime[reg]['exact_locator_recovery_rate']:.4f} 95CI={summary_by_regime[reg]['exact_recovery_boot_95_ci']} mean_margin={summary_by_regime[reg]['mean_margin']:.3f}", flush=True)

    out = {
        "schema_version": "cryptolens.m12_e4_watermark_resilience.v1",
        "n_embedded_sources": len(embed_sources),
        "n_negative_controls": len(neg_controls),
        "frozen_logit_threshold": FROZEN_TRUSTMARK_LOGIT_THRESH,
        "negative_control_fp": neg_fp,
        "negative_control_fpr": round(neg_fp / len(neg_controls), 4),
        "negative_control_fpr_cp95": [round(float(v), 4) for v in clopper_pearson_ci(neg_fp, len(neg_controls))],
        "negative_control_mean_margin": round(float(np.mean(neg_margins)), 4),
        "imperceptibility": {
            "mean_psnr_db": round(float(np.mean(psnr_list)), 3),
            "min_psnr_db": round(float(np.min(psnr_list)), 3),
            "mean_global_ssim_proxy": round(float(np.mean(ssim_list)), 5),
        },
        "latency_ms": {
            "encode_median": round(float(statistics.median(enc_ms_list)), 2),
            "decode_median": round(float(statistics.median(dec_ms_list)), 2),
        },
        "summary_by_regime": summary_by_regime,
    }
    (OUT_DIR / "e4_watermark_resilience_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def run_track_e3(manifest: dict[str, Any]) -> dict[str, Any]:
    clusters = manifest["E3_moving_cc0_videos"]
    results: dict[str, list[dict[str, Any]]] = {"scene_aware": [], "uniform": []}
    for strat in ("scene_aware", "uniform"):
        for cl in clusters:
            for clip in cl["clips"]:
                cpath = ROOT / clip["path"]
                t0 = time.perf_counter()
                rep = analyze_video_local(
                    cpath,
                    anchors_path=VIDEO_CA_CERT,
                    research_profile=True,
                    sampling_strategy=strat,
                    sampling_budget=12,
                    enable_trustmark=False,
                    use_opt_in_trufor=False,
                    allow_research_models=False,
                )
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                rec_obj = rep.get("reconciliation") or {}
                dec = rec_obj.get("primary_decision", "")
                abstained = bool(rec_obj.get("abstained", False))
                calibrated_null = rec_obj.get("calibrated_video_score") is None
                conflicts = [
                    c.get("rule_code", str(c)) if isinstance(c, dict) else str(c)
                    for c in (rep.get("conflicts") or [])
                ]
                pred_intervals = [
                    (int(seg["start_frame"]), int(seg["end_frame"]) + 1)
                    for seg in rep.get("candidate_segments", [])
                ]
                tiou = None
                if clip["is_attack"] and clip["expected_tampered_frames"]:
                    ef = clip["expected_tampered_frames"]
                    tiou = compute_temporal_iou(pred_intervals, [(min(ef), max(ef) + 1)])

                # Cryptographic / semantic major violation definitions matching M09
                prov_obj = rep.get("provenance") or {}
                has_manifest = bool(prov_obj.get("manifest_present", False))
                major_viol = False
                if clip["variant"] == "attack_c2pa_signed_plus_splice":
                    major_viol = dec == "VERIFIED_PROVENANCE" or "VCF-01" not in " ".join(str(c) for c in conflicts)
                elif not clip["is_attack"] and not has_manifest:
                    major_viol = dec in ("INVALID_PROVENANCE", "INVALID_PROVENANCE_BMFF_MISMATCH")

                review_flagged = dec in ("TEMPORAL_ANOMALY_REVIEW", "CONFLICTING_EVIDENCE_REVIEW", "CONFLICTING_EVIDENCE", "INVALID_PROVENANCE_BMFF_MISMATCH", "PASSIVE_ANOMALY_REVIEW")
                results[strat].append({
                    "cluster_id": cl["cluster_id"],
                    "variant": clip["variant"],
                    "is_attack": clip["is_attack"],
                    "decision": dec,
                    "abstained": abstained,
                    "calibrated_video_score_is_null": calibrated_null,
                    "conflicts": conflicts,
                    "tiou": round(float(tiou), 5) if tiou is not None else None,
                    "major_violation": major_viol,
                    "review_flagged": review_flagged,
                    "latency_ms": ms,
                })
        print(f"[E3] Finished strategy={strat} ({len(results[strat])} clips)", flush=True)

    # Compute cluster-level stats & paired scene_aware vs uniform tIoU test on real moving videos
    summary_by_variant: dict[str, dict[str, Any]] = {}
    for var in sorted({r["variant"] for r in results["scene_aware"]}):
        sub = [r for r in results["scene_aware"] if r["variant"] == var]
        tious = [r["tiou"] for r in sub if r["tiou"] is not None]
        summary_by_variant[var] = {
            "n": len(sub),
            "mvr": round(sum(1 for r in sub if r["major_violation"]) / len(sub), 4),
            "review_flag_rate": round(sum(1 for r in sub if r["review_flagged"]) / len(sub), 4),
            "abstention_rate": round(sum(1 for r in sub if r["abstained"]) / len(sub), 4),
            "vcf01_rate": round(sum(1 for r in sub if any(str(c).startswith("VCF-01") for c in r["conflicts"])) / len(sub), 4),
            "mean_tiou": round(float(np.mean(tious)), 4) if tious else None,
        }

    # Paired cluster mean tIoU on attacks: scene_aware vs uniform
    cl_ids = [c["cluster_id"] for c in clusters]
    sa_cl_tiou = []
    uni_cl_tiou = []
    for cid in cl_ids:
        sa_v = [r["tiou"] for r in results["scene_aware"] if r["cluster_id"] == cid and r["tiou"] is not None]
        un_v = [r["tiou"] for r in results["uniform"] if r["cluster_id"] == cid and r["tiou"] is not None]
        sa_cl_tiou.append(float(np.mean(sa_v)))
        uni_cl_tiou.append(float(np.mean(un_v)))
    diffs = np.asarray(sa_cl_tiou) - np.asarray(uni_cl_tiou)
    wil = cluster_paired_wilcoxon(diffs)
    rng = np.random.default_rng(20261215)
    sa_boot = [float(np.mean(rng.choice(sa_cl_tiou, size=len(sa_cl_tiou), replace=True))) for _ in range(2000)]
    un_boot = [float(np.mean(rng.choice(uni_cl_tiou, size=len(uni_cl_tiou), replace=True))) for _ in range(2000)]

    out = {
        "schema_version": "cryptolens.m12_e3_moving_video_results.v1",
        "n_clusters": len(clusters),
        "n_clips": len(results["scene_aware"]),
        "calibrated_video_score_always_null": all(r["calibrated_video_score_is_null"] for r in results["scene_aware"] + results["uniform"]),
        "scene_aware_overall": {
            "major_violation_rate": round(sum(1 for r in results["scene_aware"] if r["major_violation"]) / len(results["scene_aware"]), 5),
            "attack_mean_tiou": round(float(np.mean(sa_cl_tiou)), 4),
            "attack_tiou_boot95": [round(float(np.percentile(sa_boot, 2.5)), 4), round(float(np.percentile(sa_boot, 97.5)), 4)],
            "median_latency_ms": round(float(statistics.median(r["latency_ms"] for r in results["scene_aware"])), 2),
        },
        "uniform_overall": {
            "major_violation_rate": round(sum(1 for r in results["uniform"] if r["major_violation"]) / len(results["uniform"]), 5),
            "attack_mean_tiou": round(float(np.mean(uni_cl_tiou)), 4),
            "attack_tiou_boot95": [round(float(np.percentile(un_boot, 2.5)), 4), round(float(np.percentile(un_boot, 97.5)), 4)],
            "median_latency_ms": round(float(statistics.median(r["latency_ms"] for r in results["uniform"])), 2),
        },
        "paired_tiou_wilcoxon_scene_vs_uniform": wil,
        "summary_by_variant_scene_aware": summary_by_variant,
        "raw_runs": results,
    }
    (OUT_DIR / "e3_moving_video_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"[E3] Summary: MVR={out['scene_aware_overall']['major_violation_rate']:.4f}, SA tIoU={out['scene_aware_overall']['attack_mean_tiou']:.4f} vs UNI={out['uniform_overall']['attack_mean_tiou']:.4f} (p={wil['p_value']:.5f})", flush=True)
    return out


def _pixel_f1_iou(prob_map: np.ndarray, gt_mask: np.ndarray, thr: float = 0.50) -> tuple[float, float, float]:
    pred = prob_map >= thr
    gt = gt_mask > 127
    tp = int(np.sum(pred & gt))
    fp = int(np.sum(pred & ~gt))
    fn = int(np.sum(~pred & gt))
    clean_fpr = float(fp / max(1, int(np.sum(~gt))))
    if not np.any(gt):
        return 1.0 if fp == 0 else 0.0, 1.0 if fp == 0 else 0.0, clean_fpr
    f1 = (2.0 * tp) / max(1, 2 * tp + fp + fn)
    iou = tp / max(1, tp + fp + fn)
    return float(f1), float(iou), clean_fpr


def run_track_e2(manifest: dict[str, Any]) -> dict[str, Any]:
    rows = manifest["E2_cocoglide"]
    cal_cfg = json.loads(FROZEN_CAL_PATH.read_text(encoding="utf-8"))
    # Read frozen_calibration_m06_v2 params safely
    cal_params = cal_cfg.get("logit_temperature") or cal_cfg.get("selected_params") or {"inv_temp": 0.5, "bias": -0.05}
    inv_temp = float(cal_params.get("inv_temp", 0.5))
    bias = float(cal_params.get("bias", -0.05))

    ela = ElaAnalyzer()
    noise = NoiseResidualAnalyzer()

    # 1. Classical ELA + Noise across all 120 images
    classical_rows = []
    for item in rows:
        ip = ROOT / item["image_path"]
        mp = ROOT / item["mask_path"]
        with Image.open(ip) as im, Image.open(mp) as mm:
            rgb_im = im.convert("RGB")
            gt = np.asarray(mm.convert("L"))
            t0 = time.perf_counter()
            re = ela.analyze(rgb_im)
            rn = noise.analyze(rgb_im)
            ms = (time.perf_counter() - t0) * 1000.0
            comb = np.clip(0.5 * re.anomaly_map + 0.5 * rn.anomaly_map, 0.0, 1.0)
            img_sc = float(np.percentile(comb, 95))
            f1, iou, cfpr = _pixel_f1_iou(comb, gt, FROZEN_PIXEL_THRESH)
            classical_rows.append({"label": item["label"], "score": img_sc, "f1": f1, "iou": iou, "clean_fpr": cfpr, "ms": ms})

    # 2. TruFor ONNX (Research-Only) across all 120 images
    mem_before = _win32_process_memory_mb()
    backend = OfflineForensicOnnxBackend(allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False)
    trufor_rows = []
    for idx, item in enumerate(rows):
        ip = ROOT / item["image_path"]
        mp = ROOT / item["mask_path"]
        raw_bytes = ip.read_bytes()
        canon = canonicalize_for_forensics(raw_bytes)
        with Image.open(mp) as mm:
            gt = np.asarray(mm.convert("L"))
        t0 = time.perf_counter()
        out = backend.run_trufor(canon)
        ms = (time.perf_counter() - t0) * 1000.0
        cal_s = _apply_frozen_logit_temp(float(out.image_raw_score or 0.5), inv_temp, bias)
        f1, iou, cfpr = _pixel_f1_iou(out.anomaly_map, gt, FROZEN_PIXEL_THRESH)
        trufor_rows.append({
            "sample_id": item["sample_id"],
            "label": item["label"],
            "raw_score": float(out.image_raw_score or 0.5),
            "cal_score": cal_s,
            "f1": f1,
            "iou": iou,
            "clean_fpr": cfpr,
            "ms": ms,
        })
        if (idx + 1) % 30 == 0:
            print(f"[E2-TruFor] {idx + 1}/{len(rows)} completed (last {ms:.1f}ms)", flush=True)
    mem_after_trufor = _win32_process_memory_mb()
    backend.unload_all()

    # 3. SAFIRE ONNX (Permissive CC-BY-4.0) on stratified 20 pairs = 40 images (10..20 mins total -> keep first 15 pairs = 30 images OR 20 pairs = 40 images)
    fake_sub = [r for r in rows if r["label"] == 1][:15]
    real_sub = [r for r in rows if r["label"] == 0][:15]
    safire_items = fake_sub + real_sub
    safire_rows = []
    for idx, item in enumerate(safire_items):
        ip = ROOT / item["image_path"]
        mp = ROOT / item["mask_path"]
        canon = canonicalize_for_forensics(ip.read_bytes())
        with Image.open(mp) as mm:
            gt = np.asarray(mm.convert("L"))
        t0 = time.perf_counter()
        out = backend.run_safire_binary(canon)
        ms = (time.perf_counter() - t0) * 1000.0
        f1, iou, cfpr = _pixel_f1_iou(out.anomaly_map, gt, FROZEN_PIXEL_THRESH)
        safire_rows.append({
            "sample_id": item["sample_id"],
            "label": item["label"],
            "raw_score": float(out.image_raw_score or 0.5),
            "f1": f1,
            "iou": iou,
            "clean_fpr": cfpr,
            "ms": ms,
        })
        if (idx + 1) % 10 == 0:
            print(f"[E2-SAFIRE] {idx + 1}/{len(safire_items)} completed (last {ms:.1f}ms)", flush=True)
    mem_after_safire = _win32_process_memory_mb()
    backend.unload_all()

    def _agg_det(sub_rows: list[dict[str, Any]], score_key: str) -> dict[str, Any]:
        ys = [int(r["label"]) for r in sub_rows]
        ps = [float(r[score_key]) for r in sub_rows]
        fakes = [r for r in sub_rows if r["label"] == 1]
        reals = [r for r in sub_rows if r["label"] == 0]
        ece, brier = _ece_brier(ps, ys)
        rng = np.random.default_rng(20261215)
        f1_vals = [r["f1"] for r in fakes]
        f1_boot = [float(np.mean(rng.choice(f1_vals, size=len(f1_vals), replace=True))) for _ in range(2000)]
        img_fp = sum(1 for r in reals if r[score_key] >= FROZEN_PASSIVE_THRESH)
        return {
            "n_total": len(sub_rows),
            "n_fake": len(fakes),
            "n_real": len(reals),
            "image_auroc": round(_auroc_binary(ys, ps), 4),
            "ece": ece,
            "brier": brier,
            "macro_tampered_pixel_f1": round(float(np.mean(f1_vals)), 4),
            "macro_tampered_pixel_f1_boot95": [round(float(np.percentile(f1_boot, 2.5)), 4), round(float(np.percentile(f1_boot, 97.5)), 4)],
            "macro_tampered_pixel_iou": round(float(np.mean([r["iou"] for r in fakes])), 4),
            "clean_image_fpr_at_061": round(img_fp / len(reals), 4),
            "clean_pixel_fpr_at_050": round(float(np.mean([r["clean_fpr"] for r in reals])), 4),
            "median_latency_ms": round(float(statistics.median([r["ms"] for r in sub_rows])), 2),
        }

    out = {
        "schema_version": "cryptolens.m12_e2_cocoglide_results.v1",
        "dataset": "nebula/CocoGlide (split=glide, disjoint MS-COCO val2017 IDs)",
        "classical_all_120": _agg_det(classical_rows, "score"),
        "trufor_raw_all_120": _agg_det(trufor_rows, "raw_score"),
        "trufor_cal_all_120": _agg_det(trufor_rows, "cal_score"),
        "safire_permissive_subset_30": _agg_det(safire_rows, "raw_score"),
        "trufor_on_safire_subset_30": _agg_det([r for r in trufor_rows if r["sample_id"] in {s["sample_id"] for s in safire_rows}], "raw_score"),
        "memory_win32": {
            "before": mem_before,
            "after_trufor": mem_after_trufor,
            "after_safire": mem_after_safire,
        },
        "trufor_per_image": trufor_rows,
        "safire_per_image": safire_rows,
    }
    (OUT_DIR / "e2_cocoglide_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("[E2] CocoGlide Summary:")
    for k in ("classical_all_120", "trufor_raw_all_120", "trufor_cal_all_120", "safire_permissive_subset_30", "trufor_on_safire_subset_30"):
        s = out[k]
        print(f"  {k:28s}: AUROC={s['image_auroc']:.4f} PixelF1={s['macro_tampered_pixel_f1']:.4f} CleanImgFPR={s['clean_image_fpr_at_061']:.4f} CleanPixFPR={s['clean_pixel_fpr_at_050']:.4f} med={s['median_latency_ms']:.1f}ms")
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracks", nargs="+", default=["E1", "E4", "E3"], choices=["E1", "E2", "E3", "E4"])
    args = parser.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if "E1" in args.tracks:
        run_track_e1(manifest)
    if "E4" in args.tracks:
        run_track_e4()
    if "E3" in args.tracks:
        run_track_e3(manifest)
    if "E2" in args.tracks:
        run_track_e2(manifest)


if __name__ == "__main__":
    main()
