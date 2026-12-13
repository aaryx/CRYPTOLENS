"""M09-T26: Bounded video runtime, peak RAM, cancellation latency, and TrustMark CRF survival benchmark."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import cv2
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.video import analyze_video_local, probe_video_stream, stream_selected_frames  # noqa: E402
from cryptolens_ref.watermark.backend import OfflineTrustMarkOnnxBackend  # noqa: E402
from cryptolens_ref.watermark.payload import encode_locator_payload  # noqa: E402


OUT_RESULTS_DIR = ROOT / "experiments" / "mission-09" / "results"
OUT_PLOTS_DIR = ROOT / "experiments" / "mission-09" / "plots"
CA_PATH = ROOT / "datasets" / "mission-09" / "corpus_test_ca.crt"


def _encode_synth_profile(out_path: Path, width: int, height: int, duration_secs: int, fps: int = 15) -> None:
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "lavfi", "-i", f"testsrc2=size={width}x{height}:rate={fps}:duration={duration_secs}",
        "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
        "-g", "15", "-crf", "23", str(out_path),
    ]
    proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"ffmpeg failed ({width}x{height} {duration_secs}s): {proc.stderr}")


def _measure_subprocess_profile(vid_path: Path) -> dict:
    """Run analyze_video_local in an isolated fresh child process so Peak Working Set RAM is exact."""
    child_code = """
import ctypes, json, os, sys, time
from pathlib import Path
from ctypes import wintypes

sys.path.insert(0, os.environ['SRC_DIR'])
from cryptolens_ref.video import analyze_video_local

t0 = time.perf_counter()
rep = analyze_video_local(
    Path(os.environ['VID_PATH']),
    sampling_strategy='scene_aware',
    sampling_budget=12,
)
elapsed_ms = (time.perf_counter() - t0) * 1000.0

peak_ws_mib = None
if sys.platform == 'win32':
    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ('cb', wintypes.DWORD),
            ('PageFaultCount', wintypes.DWORD),
            ('PeakWorkingSetSize', ctypes.c_size_t),
            ('WorkingSetSize', ctypes.c_size_t),
            ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
            ('QuotaPagedPoolUsage', ctypes.c_size_t),
            ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
            ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
            ('PagefileUsage', ctypes.c_size_t),
            ('PeakPagefileUsage', ctypes.c_size_t),
        ]
    psapi = ctypes.WinDLL('psapi')
    kernel32 = ctypes.WinDLL('kernel32')
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    pmc = PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(pmc)
    h = kernel32.GetCurrentProcess()
    if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
        peak_ws_mib = round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 3)

print(json.dumps({
    'e2e_ms': round(elapsed_ms, 2),
    'peak_ws_mib': peak_ws_mib,
    'sampled_count': rep['sampling_coverage']['sampled_count'],
    'frames_scanned': rep['sampling_coverage']['total_frames_scanned'],
    'byte_len': Path(os.environ['VID_PATH']).stat().st_size,
}))
"""
    import os
    proc = subprocess.run(
        [sys.executable, "-c", child_code],
        shell=False,
        capture_output=True,
        text=True,
        timeout=90,
        env={**os.environ, "SRC_DIR": str(ROOT / "src"), "VID_PATH": str(vid_path)},
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Profile subprocess failed on {vid_path.name}: {proc.stderr}")
    return json.loads(proc.stdout.strip())


def _measure_trustmark_crf_survival(tmp_dir: Path) -> dict:
    lock_file = ROOT / "models" / "model-lock.json"
    try:
        backend = OfflineTrustMarkOnnxBackend.from_lockfile(lock_file, repo_root=ROOT)
    except Exception as exc:
        return {"available": False, "reason": str(exc), "crfs": {}}

    rng = np.random.default_rng(1234)
    base_img = rng.integers(30, 225, size=(256, 256, 3), dtype=np.uint8)
    base_img = cv2.GaussianBlur(base_img, (3, 3), 0.7)
    pil_clean = Image.fromarray(base_img)
    payload = encode_locator_payload(1, 1, "deadbeefcafe", ecc_schema_id=1)
    wm_pil = backend.encode(pil_clean, payload, creator_opt_in=True)
    wm_arr = np.asarray(wm_pil, dtype=np.uint8)

    crf_results = {}
    for crf in [18, 23, 28, 35]:
        mp4_p = tmp_dir / f"tm_crf_{crf}.mp4"
        cmd = [
            "ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
            "-s", "256x256", "-r", "15", "-i", "pipe:0",
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "8", "-crf", str(crf),
            str(mp4_p),
        ]
        frames_bytes = b"".join(wm_arr.tobytes() for _ in range(12))
        proc = subprocess.run(cmd, input=frames_bytes, shell=False, capture_output=True, timeout=30)
        assert proc.returncode == 0
        decoded_ok = 0
        bers = []
        margins = []
        probed = list(stream_selected_frames(mp4_p, target_indices={0, 4, 8}))
        try:
            for fr in probed:
                dec = backend.decode(Image.fromarray(fr.rgb_u8), expected_bitstring=payload.raw_bitstring)
                if dec.detected and dec.payload and dec.payload.locator_hex == payload.locator_hex:
                    decoded_ok += 1
                if dec.ber is not None:
                    bers.append(float(dec.ber))
                margins.append(float(dec.confidence_margin))
        finally:
            for fr in probed:
                fr.release()
        crf_results[str(crf)] = {
            "frames_probed": len(probed),
            "exact_locator_matches": decoded_ok,
            "mean_ber": round(float(np.mean(bers)), 5) if bers else None,
            "mean_logit_margin": round(float(np.mean(margins)), 4) if margins else None,
        }
    return {"available": True, "crfs": crf_results}


def main() -> None:
    OUT_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    OUT_PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    profiles = [
        ("480p", 854, 480, 5),
        ("480p", 854, 480, 10),
        ("480p", 854, 480, 30),
        ("720p", 1280, 720, 5),
        ("720p", 1280, 720, 10),
        ("720p", 1280, 720, 30),
        ("1080p", 1920, 1080, 5),
        ("1080p", 1920, 1080, 10),
        ("1080p", 1920, 1080, 30),
    ]

    matrix_results = []
    cancel_latency_ms = None

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        for label, w, h, dur in profiles:
            p = tdir / f"{label}_{dur}s.mp4"
            _encode_synth_profile(p, w, h, dur, fps=15)
            meas = _measure_subprocess_profile(p)
            meas["resolution"] = label
            meas["width"] = w
            meas["height"] = h
            meas["duration_secs"] = dur
            matrix_results.append(meas)

            if label == "1080p" and dur == 30:
                t_c0 = time.perf_counter()
                seen = 0
                try:
                    for fr in stream_selected_frames(p, target_indices=set(range(90)), cancel_check=lambda: seen >= 1):
                        seen += 1
                        fr.release()
                except Exception:
                    pass
                cancel_latency_ms = round((time.perf_counter() - t_c0) * 1000.0, 2)

        tm_crf = _measure_trustmark_crf_survival(tdir)

    summary = {
        "schema_version": "cryptolens.video_resource_benchmark.v1",
        "hardware_platform": sys.platform,
        "resolution_duration_matrix": matrix_results,
        "cancel_latency_1080p_30s_ms": cancel_latency_ms,
        "trustmark_h264_crf_survival": tm_crf,
    }
    res_path = OUT_RESULTS_DIR / "resource_benchmark_summary.json"
    res_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")

    # Plot RQ4 latency & peak RSS
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.0))
    for res_name, color in [("480p", "#38bdf8"), ("720p", "#818cf8"), ("1080p", "#f472b6")]:
        sub = [r for r in matrix_results if r["resolution"] == res_name]
        durs = [r["duration_secs"] for r in sub]
        lat = [r["e2e_ms"] for r in sub]
        ram = [r["peak_ws_mib"] or 0.0 for r in sub]
        ax1.plot(durs, lat, marker="o", label=res_name, color=color)
        ax2.plot(durs, ram, marker="s", label=res_name, color=color)
    ax1.set_title("RQ4: E2E Video Verification Latency (scene_aware B=12)")
    ax1.set_xlabel("Clip Duration (s)")
    ax1.set_ylabel("Latency (ms)")
    ax1.legend()
    ax2.set_title("RQ4: Process Peak Working Set RAM (Windows PSAPI)")
    ax2.set_xlabel("Clip Duration (s)")
    ax2.set_ylabel("Peak RSS / Working Set (MiB)")
    ax2.legend()
    fig.tight_layout()
    fig.savefig(OUT_PLOTS_DIR / "rq4_resolution_latency_ram.png", dpi=150)
    plt.close(fig)

    if tm_crf.get("available"):
        fig, ax = plt.subplots(figsize=(6.2, 3.8))
        crfs = sorted(tm_crf["crfs"].keys(), key=int)
        bers = [tm_crf["crfs"][c]["mean_ber"] or 0.0 for c in crfs]
        ax.plot([int(c) for c in crfs], bers, marker="o", color="#f59e0b")
        ax.set_title("TrustMark Q Per-Frame Watermark BER under H.264 CRF")
        ax.set_xlabel("FFmpeg libx264 CRF (Higher = Heavier Lossy Compression)")
        ax.set_ylabel("Mean Bit Error Rate (BER)")
        fig.tight_layout()
        fig.savefig(OUT_PLOTS_DIR / "rq4_trustmark_crf_survival.png", dpi=150)
        plt.close(fig)

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
