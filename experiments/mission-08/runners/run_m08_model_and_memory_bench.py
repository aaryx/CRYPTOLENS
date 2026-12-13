"""M08-T13, M08-T14, M08-T15, M08-T19, M08-T20: ONNX Model Optimization, Numerical Parity, OS Memory & Paired Benchmarks.

Runs memory-heavy stages in clean isolated subprocesses measuring true Win32 `GetProcessMemoryInfo`
Peak Working Set & Private Bytes separately from Python `tracemalloc`, evaluating only the disjoint
Mission 08 development corpus (`datasets/mission-08/dev-corpus-manifest.json`).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import gc
import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

import numpy as np
import onnx
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
from PIL import Image
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend
from cryptolens_ref.watermark.payload import decode_bitstream_trustmark

DEV_MANIFEST = ROOT / "datasets" / "mission-08" / "dev-corpus-manifest.json"
TOL_PATH = ROOT / "experiments" / "mission-08" / "config" / "optimization_tolerances.json"
OPT_MODELS_DIR = ROOT / "data" / "raw" / "m08_optimized_models"
RESULTS_OUT = ROOT / "experiments" / "mission-08" / "results" / "model_and_memory_results.json"
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_CLI = ROOT / "target" / "release" / _EXE


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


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


def get_os_memory_mb() -> dict[str, float]:
    if sys.platform != "win32":
        import resource  # noqa: PLC0415

        ru = resource.getrusage(resource.RUSAGE_SELF)
        return {"platform": sys.platform, "peak_rss_mb": ru.ru_maxrss / 1024.0}
    psapi = ctypes.WinDLL("psapi")
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    pmc = PROCESS_MEMORY_COUNTERS_EX()
    pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
    hproc = kernel32.GetCurrentProcess()
    psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb)
    return {
        "platform": "win32_GetProcessMemoryInfo",
        "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 3),
        "peak_working_set_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 3),
        "private_bytes_mb": round(pmc.PrivateUsage / (1024 * 1024), 3),
        "peak_commit_mb": round(pmc.PeakPagefileUsage / (1024 * 1024), 3),
    }


def _bootstrap_ci(vals: list[float], n_boot: int = 2000, seed: int = 20261213) -> dict[str, float]:
    arr = np.asarray(vals, dtype=np.float64)
    if arr.size == 0:
        return {"mean": 0.0, "median": 0.0, "p95": 0.0, "ci_low": 0.0, "ci_high": 0.0}
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    boot_meds = np.median(arr[idx], axis=1)
    return {
        "mean": round(float(np.mean(arr)), 4),
        "median": round(float(np.median(arr)), 4),
        "p95": round(float(np.percentile(arr, 95)), 4),
        "ci95_low": round(float(np.percentile(boot_meds, 2.5)), 4),
        "ci95_high": round(float(np.percentile(boot_meds, 97.5)), 4),
    }


def _pixel_metrics(prob: np.ndarray, mask: np.ndarray, thr: float = 0.5) -> dict[str, float]:
    gt = mask > 127
    pred = prob >= thr
    tp = int(np.sum(pred & gt))
    fp = int(np.sum(pred & (~gt)))
    fn = int(np.sum((~pred) & gt))
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    iou = tp / max(1, tp + fp + fn)
    try:
        auroc = float(roc_auc_score(gt.astype(np.uint8).ravel(), prob.ravel()))
    except Exception:
        auroc = 0.5
    return {"pixel_f1": f1, "pixel_iou": iou, "pixel_auroc": auroc}


def _inspect_onnx(path: Path) -> dict[str, Any]:
    m = onnx.load(str(path), load_external_data=False)
    op_counts: dict[str, int] = {}
    for n in m.graph.node:
        op_counts[n.op_type] = op_counts.get(n.op_type, 0) + 1
    top_ops = dict(sorted(op_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8])
    return {
        "path": path.name,
        "size_mb": round(path.stat().st_size / (1024 * 1024), 3),
        "sha256": _sha256_file(path),
        "ir_version": int(m.ir_version),
        "opsets": [(o.domain or "ai.onnx", int(o.version)) for o in m.opset_import],
        "node_count": len(m.graph.node),
        "initializer_count": len(m.graph.initializer),
        "top_ops": top_ops,
    }


def _prepare_candidates() -> list[dict[str, Any]]:
    OPT_MODELS_DIR.mkdir(parents=True, exist_ok=True)
    artifacts: list[dict[str, Any]] = []

    tm_dec = ROOT / "models" / "trustmark" / "decoder_Q.onnx"
    artifacts.append({"role": "trustmark_fp32_ref", **_inspect_onnx(tm_dec)})

    # Export pre-optimized FP32 ONNX graph (constant folding + ORT_ENABLE_ALL)
    tm_opt = OPT_MODELS_DIR / "decoder_Q_ort_opt.onnx"
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.optimized_model_filepath = str(tm_opt)
    _ = ort.InferenceSession(str(tm_dec), sess_options=opts, providers=["CPUExecutionProvider"])
    artifacts.append({"role": "trustmark_fp32_ort_opt", **_inspect_onnx(tm_opt)})

    # Export Dynamic INT8 candidate for TrustMark Q Decoder (linear Gemm/MatMul only; mixed float16 Resize/Conv incompat)
    tm_int8 = OPT_MODELS_DIR / "decoder_Q_int8_dyn.onnx"
    if tm_int8.exists():
        tm_int8.unlink()
    try:
        quantize_dynamic(
            model_input=str(tm_dec),
            model_output=str(tm_int8),
            op_types_to_quantize=["MatMul", "Gemm"],
            weight_type=QuantType.QUInt8,
        )
        artifacts.append({"role": "trustmark_int8_dyn", **_inspect_onnx(tm_int8)})
    except Exception as exc:  # noqa: BLE001
        artifacts.append({"role": "trustmark_int8_dyn", "export_failed": str(exc)})

    # Export Dynamic INT8 candidate for TruFor (research-only experiment; MatMul/Gemm)
    tf_fp32 = ROOT / "models" / "forensics" / "trufor_research_v1.onnx"
    artifacts.append({"role": "trufor_fp32_ref", **_inspect_onnx(tf_fp32)})
    tf_int8 = OPT_MODELS_DIR / "trufor_research_v1_int8_dyn.onnx"
    if tf_int8.exists():
        tf_int8.unlink()
    try:
        quantize_dynamic(
            model_input=str(tf_fp32),
            model_output=str(tf_int8),
            op_types_to_quantize=["MatMul", "Gemm"],
            weight_type=QuantType.QUInt8,
        )
        artifacts.append({"role": "trufor_int8_dyn", **_inspect_onnx(tf_int8)})
    except Exception as exc:  # noqa: BLE001
        artifacts.append({"role": "trufor_int8_dyn", "export_failed": str(exc)})

    artifacts.append({"role": "safire_enc_fp32_ref", **_inspect_onnx(ROOT / "models" / "forensics" / "safire_encoder_v1.onnx")})
    artifacts.append({"role": "safire_dec_fp32_ref", **_inspect_onnx(ROOT / "models" / "forensics" / "safire_decoder_v1.onnx")})
    return artifacts


def _child_worker(task: str) -> None:
    manifest = json.loads(DEV_MANIFEST.read_text(encoding="utf-8"))
    items = manifest["items"]
    tols = json.loads(TOL_PATH.read_text(encoding="utf-8"))["tolerances"]
    tracemalloc.start()

    if task in ("tm_fp32", "tm_ort_opt", "tm_int8"):
        wm_items = [x for x in items if x["category"] in ("watermarked_media", "untampered")][:16]
        model_map = {
            "tm_fp32": ROOT / "models" / "trustmark" / "decoder_Q.onnx",
            "tm_ort_opt": OPT_MODELS_DIR / "decoder_Q_ort_opt.onnx",
            "tm_int8": OPT_MODELS_DIR / "decoder_Q_int8_dyn.onnx",
        }
        mpath = model_map[task]
        ref_path = ROOT / "models" / "trustmark" / "decoder_Q.onnx"
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 4
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        t0 = time.perf_counter()
        try:
            sess = ort.InferenceSession(str(mpath), sess_options=opts, providers=["CPUExecutionProvider"])
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {
                        "task": task,
                        "skipped": True,
                        "passes_predeclared_tolerance": False,
                        "rejection_reason": f"ONNXRuntime quantization/load rejected: {exc}",
                    }
                )
            )
            return
        load_ms = (time.perf_counter() - t0) * 1000.0
        in_name = sess.get_inputs()[0].name
        out_name = sess.get_outputs()[0].name

        # Reference logits when comparing
        ref_sess = ort.InferenceSession(str(ref_path), sess_options=opts, providers=["CPUExecutionProvider"]) if task != "tm_fp32" else sess

        maes: list[float] = []
        max_abs: list[float] = []
        ber_deltas: list[float] = []
        msg_agree = 0
        det_agree = 0
        lats: list[float] = []

        for idx, it in enumerate(wm_items):
            with Image.open(ROOT / it["local_relpath"]) as im0:
                rgb = im0.convert("RGB").resize((256, 256), Image.Resampling.BILINEAR)
            arr = (np.asarray(rgb, dtype=np.float32) / 255.0 * 2.0 - 1.0).transpose(2, 0, 1)[None].copy()
            t_run = time.perf_counter()
            logits = sess.run([out_name], {in_name: arr})[0].reshape(-1)
            dt = (time.perf_counter() - t_run) * 1000.0
            if idx >= 1:
                lats.append(dt)
            ref_logits = logits if ref_sess is sess else ref_sess.run([ref_sess.get_outputs()[0].name], {ref_sess.get_inputs()[0].name: arr})[0].reshape(-1)
            maes.append(float(np.mean(np.abs(logits - ref_logits))))
            max_abs.append(float(np.max(np.abs(logits - ref_logits))))

            bits_cand = "".join("1" if v > 0 else "0" for v in logits)
            bits_ref = "".join("1" if v > 0 else "0" for v in ref_logits)
            ber_deltas.append(sum(a != b for a, b in zip(bits_cand, bits_ref)) / len(bits_ref))
            det_c = float(np.mean(np.abs(logits))) >= 5.794
            det_r = float(np.mean(np.abs(ref_logits))) >= 5.794
            if det_c == det_r:
                det_agree += 1
            if task != "tm_fp32":
                try:
                    p_c = decode_bitstream_trustmark(bits_cand, 1)
                    p_r = decode_bitstream_trustmark(bits_ref, 1)
                    if p_c == p_r:
                        msg_agree += 1
                except Exception:
                    if bits_cand == bits_ref:
                        msg_agree += 1
            else:
                msg_agree += 1

        _, py_peak = tracemalloc.get_traced_memory()
        tol = tols["trustmark_q_decoder"]
        mean_mae = float(np.mean(maes))
        mean_ber = float(np.mean(ber_deltas))
        msg_rate = msg_agree / len(wm_items)
        det_rate = det_agree / len(wm_items)
        passes = (
            mean_mae <= tol["max_logit_mae"]
            and mean_ber <= tol["max_bit_error_rate_delta"]
            and msg_rate >= tol["min_message_recovery_agreement"]
            and det_rate >= tol["min_detection_verdict_agreement"]
        )
        print(
            json.dumps(
                {
                    "task": task,
                    "load_ms": round(load_ms, 2),
                    "latency_stats_ms": _bootstrap_ci(lats),
                    "logit_mae": round(mean_mae, 5),
                    "max_abs_err": round(float(max(max_abs)), 5),
                    "bit_error_rate_delta": round(mean_ber, 5),
                    "message_recovery_agreement": round(msg_rate, 4),
                    "detection_verdict_agreement": round(det_rate, 4),
                    "passes_predeclared_tolerance": passes,
                    "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3),
                    "os_memory": get_os_memory_mb(),
                }
            )
        )
        return

    if task in ("trufor_base", "trufor_tuned", "trufor_int8"):
        eval_items = [x for x in items if x["category"] in ("untampered", "controlled_manipulation")][:12]
        threads = 1 if task == "trufor_base" else 4
        arena = task == "trufor_base"
        backend = OfflineForensicOnnxBackend(
            allow_research_models=True,
            intra_op_threads=threads,
            enable_cpu_mem_arena=arena,
            enable_mem_pattern=arena,
            graph_optimization_level="basic" if task == "trufor_base" else "all",
        )
        if task == "trufor_int8":
            int8_path = OPT_MODELS_DIR / "trufor_research_v1_int8_dyn.onnx"
            if not int8_path.exists():
                print(json.dumps({"task": task, "skipped": True, "reason": "trufor_int8 export unavailable"}))
                return
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 4
            opts.inter_op_num_threads = 1
            try:
                sess = ort.InferenceSession(str(int8_path), sess_options=opts, providers=["CPUExecutionProvider"])
            except Exception as exc:  # noqa: BLE001
                print(
                    json.dumps(
                        {
                            "task": task,
                            "skipped": True,
                            "passes_predeclared_tolerance": False,
                            "rejection_reason": f"TruFor INT8 load rejected: {exc}",
                        }
                    )
                )
                return
            backend._entries = backend._load_lock_entries()
            backend._sessions["trufor-research-v1"] = sess

        scores: list[float] = []
        gt_labels: list[int] = []
        f1s: list[float] = []
        ious: list[float] = []
        aurocs: list[float] = []
        lats: list[float] = []
        maps_summary: list[float] = []

        for idx, it in enumerate(eval_items):
            canon = canonicalize_for_forensics((ROOT / it["local_relpath"]).read_bytes())
            t0 = time.perf_counter()
            out = backend.run_trufor(canon)
            dt = (time.perf_counter() - t0) * 1000.0
            if idx >= 1:
                lats.append(dt)
            scores.append(float(out.image_raw_score or 0.0))
            gt_labels.append(1 if it["label_tampered"] else 0)
            maps_summary.append(float(np.mean(out.anomaly_map)))
            if it["mask_relpath"]:
                m_arr = np.asarray(Image.open(ROOT / it["mask_relpath"]).convert("L"), dtype=np.uint8)
                pm = _pixel_metrics(out.anomaly_map, m_arr)
                f1s.append(pm["pixel_f1"])
                ious.append(pm["pixel_iou"])
                aurocs.append(pm["pixel_auroc"])

        _, py_peak = tracemalloc.get_traced_memory()
        img_auroc = float(roc_auc_score(gt_labels, scores)) if len(set(gt_labels)) > 1 else 0.5
        print(
            json.dumps(
                {
                    "task": task,
                    "latency_stats_ms": _bootstrap_ci(lats),
                    "image_auroc": round(img_auroc, 4),
                    "mean_pixel_f1": round(float(np.mean(f1s)) if f1s else 0.0, 4),
                    "mean_pixel_iou": round(float(np.mean(ious)) if ious else 0.0, 4),
                    "mean_pixel_auroc": round(float(np.mean(aurocs)) if aurocs else 0.0, 4),
                    "scores": [round(s, 5) for s in scores],
                    "mean_map_vals": [round(m, 5) for m in maps_summary],
                    "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3),
                    "os_memory": get_os_memory_mb(),
                }
            )
        )
        return

    if task == "trufor_highres_tiling":
        hi_items = [x for x in items if x["category"] == "high_resolution_peripheral_splice"]
        med_items = [x for x in items if x["category"] == "controlled_manipulation"][:4]
        backend = OfflineForensicOnnxBackend(
            allow_research_models=True,
            intra_op_threads=4,
            enable_cpu_mem_arena=False,
            enable_mem_pattern=False,
        )
        # 1. High-res 2048x1536 peripheral splice: 512 center-crop vs overlapping 512x512 tiled
        hi_rows = []
        for it in hi_items:
            raw_b = (ROOT / it["local_relpath"]).read_bytes()
            canon = canonicalize_for_forensics(raw_b)
            m_arr = np.asarray(Image.open(ROOT / it["mask_relpath"]).convert("L"), dtype=np.uint8)
            # Bounded center-512 crop (M07 naive memory bound pattern)
            cy, cx = canon.oriented_shape[0] // 2, canon.oriented_shape[1] // 2
            crop_img = Image.fromarray(canon.oriented_rgb[cy - 256 : cy + 256, cx - 256 : cx + 256])
            buf = __import__("io").BytesIO()
            crop_img.save(buf, format="PNG")
            crop_canon = canonicalize_for_forensics(buf.getvalue())
            out_crop = backend.run_trufor(crop_canon)

            t0 = time.perf_counter()
            out_tiled = backend.run_trufor_tiled(canon, tile_size=512, stride=384)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            pm_tiled = _pixel_metrics(out_tiled.anomaly_map, m_arr)
            hi_rows.append(
                {
                    "item_id": it["item_id"],
                    "center_crop_512_score": round(float(out_crop.image_raw_score or 0.0), 4),
                    "tiled_max_score": round(float(out_tiled.image_raw_score or 0.0), 4),
                    "tiled_latency_ms": round(dt_ms, 2),
                    "tile_count": out_tiled.extra_metrics["tile_count"],
                    "tiled_pixel_f1": round(pm_tiled["pixel_f1"], 4),
                    "tiled_pixel_iou": round(pm_tiled["pixel_iou"], 4),
                    "tiled_pixel_auroc": round(pm_tiled["pixel_auroc"], 4),
                }
            )

        # 2. Boundary artifact quantification on 640x480 direct vs 512x512 tiled
        seam_diffs: list[float] = []
        f1_deltas: list[float] = []
        for it in med_items:
            canon = canonicalize_for_forensics((ROOT / it["local_relpath"]).read_bytes())
            m_arr = np.asarray(Image.open(ROOT / it["mask_relpath"]).convert("L"), dtype=np.uint8)
            out_dir = backend.run_trufor(canon)
            out_til = backend.run_trufor_tiled(canon, tile_size=512, stride=384)
            seam_diffs.append(float(np.mean(np.abs(out_dir.anomaly_map - out_til.anomaly_map))))
            pm_d = _pixel_metrics(out_dir.anomaly_map, m_arr)["pixel_f1"]
            pm_t = _pixel_metrics(out_til.anomaly_map, m_arr)["pixel_f1"]
            f1_deltas.append(pm_t - pm_d)

        _, py_peak = tracemalloc.get_traced_memory()
        print(
            json.dumps(
                {
                    "task": task,
                    "highres_peripheral_checks": hi_rows,
                    "medium_direct_vs_tiled_map_mae": round(float(np.mean(seam_diffs)), 4),
                    "medium_direct_vs_tiled_f1_delta": round(float(np.mean(f1_deltas)), 4),
                    "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3),
                    "os_memory": get_os_memory_mb(),
                }
            )
        )
        return

    if task in ("safire_base", "safire_tuned"):
        eval_items = [x for x in items if x["category"] in ("untampered", "controlled_manipulation")][:4]
        threads = 1 if task == "safire_base" else 4
        arena = task == "safire_base"
        backend = OfflineForensicOnnxBackend(
            allow_research_models=False,
            intra_op_threads=threads,
            enable_cpu_mem_arena=arena,
            enable_mem_pattern=arena,
        )
        lats: list[float] = []
        f1s: list[float] = []
        scores: list[float] = []
        for idx, it in enumerate(eval_items):
            canon = canonicalize_for_forensics((ROOT / it["local_relpath"]).read_bytes())
            t0 = time.perf_counter()
            out = backend.run_safire_binary(canon, grid_side=6)
            dt = (time.perf_counter() - t0) * 1000.0
            if idx >= 1:
                lats.append(dt)
            scores.append(float(out.image_raw_score or 0.0))
            if it["mask_relpath"]:
                m_arr = np.asarray(Image.open(ROOT / it["mask_relpath"]).convert("L"), dtype=np.uint8)
                f1s.append(_pixel_metrics(out.anomaly_map, m_arr)["pixel_f1"])
        _, py_peak = tracemalloc.get_traced_memory()
        print(
            json.dumps(
                {
                    "task": task,
                    "latency_stats_ms": _bootstrap_ci(lats),
                    "mean_pixel_f1": round(float(np.mean(f1s)) if f1s else 0.0, 4),
                    "scores": [round(s, 5) for s in scores],
                    "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3),
                    "os_memory": get_os_memory_mb(),
                }
            )
        )
        return

    if task == "seq_vs_residency":
        it = next(x for x in items if x["category"] == "watermarked_media")
        # Strictly sequential: TrustMark encode/decode -> unload -> Classical + Spatial
        wm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)
        with Image.open(ROOT / it["local_relpath"]) as im0:
            _ = wm.decode_raw_logits(im0)
        del wm
        gc.collect()
        backend = OfflineForensicOnnxBackend(
            allow_research_models=True,
            intra_op_threads=4,
            enable_cpu_mem_arena=False,
            enable_mem_pattern=False,
        )
        canon = canonicalize_for_forensics((ROOT / it["local_relpath"]).read_bytes())
        _ = backend.run_trufor(canon)
        backend.unload_all()
        _, py_peak = tracemalloc.get_traced_memory()
        print(json.dumps({"task": task, "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3), "os_memory": get_os_memory_mb()}))
        return


def _bench_fast_path() -> dict[str, Any]:
    manifest = json.loads(DEV_MANIFEST.read_text(encoding="utf-8"))
    signed_items = [x for x in manifest["items"] if x["category"] == "signed_c2pa"]
    pk_ca = ROOT / "data" / "raw" / "m08_dev_corpus" / "pki" / "dev_ca.crt"

    # Benchmark per-image native Rust `verify` vs batched cold+warm Rust `bench`
    rust_verify_ms: list[float] = []
    rust_ser_ms: list[float] = []
    for it in signed_items:
        p = ROOT / it["local_relpath"]
        out = subprocess.run(
            [str(RUST_CLI), "bench", "--input", str(p), "--anchors", str(pk_ca), "--iterations", "5"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        doc = json.loads(out)
        rust_verify_ms.extend(doc["verify_ms"][1:])  # warm runs
        rust_ser_ms.extend(doc["serialize_ms"][1:])

    # Spatial verification latency on M08 signed JPEGs
    spatial_verify_ms: list[float] = []
    for it in signed_items:
        p = ROOT / it["local_relpath"]
        proof = ROOT / "data" / "raw" / "m08_dev_corpus" / "variants" / it["notes"]
        out = subprocess.run(
            [str(RUST_CLI), "spatial-bench", "--input", str(p), "--iterations", "5"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        sdoc = json.loads(out)
        spatial_verify_ms.extend(sdoc["verify_full_ms"][1:])

    return {
        "n_signed_items": len(signed_items),
        "rust_native_c2pa_verify_ms": _bootstrap_ci(rust_verify_ms),
        "rust_native_serialize_ms": _bootstrap_ci(rust_ser_ms),
        "rust_native_spatial_verify_ms": _bootstrap_ci(spatial_verify_ms),
    }


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
        _child_worker(sys.argv[2])
        return

    RESULTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    artifacts = _prepare_candidates()

    worker_tasks = [
        "tm_fp32",
        "tm_ort_opt",
        "tm_int8",
        "trufor_base",
        "trufor_tuned",
        "trufor_int8",
        "trufor_highres_tiling",
        "safire_base",
        "safire_tuned",
        "seq_vs_residency",
    ]
    worker_results: dict[str, Any] = {}
    for wt in worker_tasks:
        print(f"Running isolated benchmark worker: {wt} ...", flush=True)
        res = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--worker", wt],
            check=True,
            capture_output=True,
            text=True,
        )
        worker_results[wt] = json.loads(res.stdout.strip().splitlines()[-1])

    # Evaluate TruFor tolerance comparisons against trufor_base
    tols = json.loads(TOL_PATH.read_text(encoding="utf-8"))["tolerances"]["trufor_research_v1"]
    base_tf = worker_results["trufor_base"]
    for key in ("trufor_tuned", "trufor_int8"):
        cand = worker_results[key]
        if cand.get("skipped"):
            continue
        score_mae = float(np.mean(np.abs(np.array(cand["scores"]) - np.array(base_tf["scores"]))))
        map_mae = float(np.mean(np.abs(np.array(cand["mean_map_vals"]) - np.array(base_tf["mean_map_vals"]))))
        auroc_drop = base_tf["mean_pixel_auroc"] - cand["mean_pixel_auroc"]
        f1_drop = base_tf["mean_pixel_f1"] - cand["mean_pixel_f1"]
        iou_drop = base_tf["mean_pixel_iou"] - cand["mean_pixel_iou"]
        cand["accuracy_vs_fp32_ref"] = {
            "image_score_mae": round(score_mae, 5),
            "pixel_map_mae": round(map_mae, 5),
            "pixel_auroc_drop": round(auroc_drop, 4),
            "pixel_f1_drop": round(f1_drop, 4),
            "pixel_iou_drop": round(iou_drop, 4),
            "passes_predeclared_tolerance": (
                score_mae <= tols["max_image_score_mae"]
                and map_mae <= tols["max_pixel_map_mae"]
                and auroc_drop <= tols["max_pixel_auroc_drop"]
                and f1_drop <= tols["max_pixel_f1_drop"]
                and iou_drop <= tols["max_pixel_iou_drop"]
            ),
        }

    fast_bench = _bench_fast_path()
    report = {
        "schema_version": "cryptolens.m08_model_memory_bench.v1",
        "artifacts": artifacts,
        "isolated_worker_benchmarks": worker_results,
        "native_fast_path_benchmarks": fast_bench,
    }
    RESULTS_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved complete model & OS memory benchmarks -> {RESULTS_OUT}")


if __name__ == "__main__":
    main()
