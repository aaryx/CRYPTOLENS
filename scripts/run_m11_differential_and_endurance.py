"""M11-T29 & M11-T30: Cross-surface differential parity and OS-level memory/endurance harness."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import datetime
import gc
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.product import build_python_unified_audit_report

SCHEMA_V11 = json.loads((ROOT / "schemas" / "audit-report.v1.1.schema.json").read_text(encoding="utf-8"))
ALLOWED_STATES = set(
    SCHEMA_V11["properties"]["proactive_watermarks"]["properties"]["status"]["enum"]
)


def _get_cli() -> Path:
    exe = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"
    rel = ROOT / "target" / "release" / exe
    dbg = ROOT / "target" / "debug" / exe
    return rel if rel.exists() else dbg


def _os_rss_bytes() -> int:
    if sys.platform == "win32":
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

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
            wintypes.DWORD,
        ]
        kernel32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = PROCESS_MEMORY_COUNTERS_EX()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
        proc = kernel32.GetCurrentProcess()
        if kernel32.K32GetProcessMemoryInfo(proc, ctypes.byref(counters), counters.cb):
            return int(counters.WorkingSetSize)
        raise RuntimeError(f"K32GetProcessMemoryInfo failed: winerr={ctypes.get_last_error()}")
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def run_differential_suite(cli: Path, tmp_dir: Path) -> dict[str, Any]:
    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    signed_jpg = ROOT / "datasets" / "pilot" / "assets" / "src_00_c2pa_signed.jpg"
    tampered_jpg = tmp_dir / "tampered_signed.jpg"
    raw_jpg = bytearray(signed_jpg.read_bytes())
    raw_jpg[-24] ^= 0x3C
    tampered_jpg.write_bytes(bytes(raw_jpg))
    signed_mp4 = ROOT / "experiments" / "video-fixtures" / "sample_signed_research_160x120.mp4"
    video_ca = ROOT / "experiments" / "video-fixtures" / "sample_signed_video_public_ca.crt"
    trunc_mp4 = tmp_dir / "truncated.mp4"
    trunc_mp4.write_bytes(signed_mp4.read_bytes()[:256])

    cases = [
        {"id": "diff_clean_png", "path": clean_png, "anchors": None, "research": False, "expect_exit": 0},
        {"id": "diff_signed_jpg_strict_untrusted", "path": signed_jpg, "anchors": None, "research": False, "expect_exit": 0},
        {"id": "diff_signed_jpg_research", "path": signed_jpg, "anchors": None, "research": True, "expect_exit": 0},
        {"id": "diff_tampered_jpg", "path": tampered_jpg, "anchors": None, "research": True, "expect_exit": 0},
        {"id": "diff_signed_mp4_with_ca", "path": signed_mp4, "anchors": video_ca, "research": True, "expect_exit": 0},
        {"id": "diff_truncated_mp4", "path": trunc_mp4, "anchors": None, "research": False, "expect_exit": 3},
    ]

    results: list[dict[str, Any]] = []
    all_ok = True
    for c in cases:
        cmd = [str(cli), "verify", str(c["path"]), "--profile", "fast", "--json"]
        if c["anchors"] is not None:
            cmd.extend(["--anchors", str(c["anchors"])])
        if c["research"]:
            cmd.append("--research-profile")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        exit_match = proc.returncode == c["expect_exit"]
        rust_ok = False
        py_ok = False
        status_match = False
        cal_null = True
        if c["expect_exit"] == 0 and exit_match:
            rj = json.loads(proc.stdout)
            jsonschema.validate(instance=rj, schema=SCHEMA_V11)
            rust_ok = rj["schema_version"] == "cryptolens.audit_report.v1.1"
            pj = build_python_unified_audit_report(
                c["path"],
                anchors_path=c["anchors"],
                research_profile=c["research"],
                profile="fast",
            )
            jsonschema.validate(instance=pj, schema=SCHEMA_V11)
            py_ok = pj["schema_version"] == "cryptolens.audit_report.v1.1"
            status_match = rj["cryptographic_provenance"]["status"] == pj["cryptographic_provenance"]["status"]
            cal_null = (rj["temporal_forensics"]["calibrated_video_score"] is None) and (
                pj["temporal_forensics"]["calibrated_video_score"] is None
            )
            for card in ("proactive_watermarks", "spatial_forensics", "temporal_forensics"):
                assert rj[card]["status"] in ALLOWED_STATES
                assert pj[card]["status"] in ALLOWED_STATES
                assert isinstance(rj[card]["executed"], bool)
                assert isinstance(pj[card]["executed"], bool)
        elif c["expect_exit"] != 0 and exit_match:
            rust_ok = True
            py_ok = True
            status_match = True

        passed = exit_match and rust_ok and py_ok and status_match and cal_null
        if not passed:
            all_ok = False
        results.append(
            {
                "case_id": c["id"],
                "exit_code": proc.returncode,
                "exit_match": exit_match,
                "schema_v1_1_rust": rust_ok,
                "schema_v1_1_py": py_ok,
                "provenance_status_match": status_match,
                "calibrated_video_score_null": cal_null,
                "passed": passed,
            }
        )

    return {"all_passed": all_ok, "cases": results}


def run_endurance_benchmark(cli: Path, tmp_dir: Path) -> dict[str, Any]:
    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    signed_jpg = ROOT / "datasets" / "pilot" / "assets" / "src_00_c2pa_signed.jpg"
    signed_mp4 = ROOT / "experiments" / "video-fixtures" / "sample_signed_research_160x120.mp4"
    video_ca = ROOT / "experiments" / "video-fixtures" / "sample_signed_video_public_ca.crt"

    gc.collect()
    baseline_rss = _os_rss_bytes()
    rss_samples: list[int] = [baseline_rss]
    img_latencies_ms: list[float] = []
    vid_latencies_ms: list[float] = []
    bundle_latencies_ms: list[float] = []

    # 1. 40 repeated image verifications (clean PNG + signed JPEG alternating)
    for i in range(40):
        target = clean_png if (i % 2 == 0) else signed_jpg
        t0 = time.perf_counter()
        rep = build_python_unified_audit_report(target, profile="fast", research_profile=True)
        assert rep["schema_version"] == "cryptolens.audit_report.v1.1"
        img_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if i % 10 == 9:
            rss_samples.append(_os_rss_bytes())

    # 2. 10 bounded video verifications
    for i in range(10):
        t0 = time.perf_counter()
        vrep = build_python_unified_audit_report(
            signed_mp4, anchors_path=video_ca, profile="fast", research_profile=True
        )
        assert vrep["temporal_forensics"]["calibrated_video_score"] is None
        vid_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        rss_samples.append(_os_rss_bytes())

    # 3. 15 CLI verify + bundle write + bundle verify cycles (checking leftover temp files)
    bbase = tmp_dir / "endurance_bundles"
    bbase.mkdir(parents=True, exist_ok=True)
    for i in range(15):
        bdir = bbase / f"b_{i:02d}"
        t0 = time.perf_counter()
        vr = subprocess.run(
            [str(cli), "verify", str(clean_png), "--bundle-dir", str(bdir), "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert vr.returncode == 0
        vbr = subprocess.run(
            [str(cli), "report", "verify-bundle", str(bdir), "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert vbr.returncode == 0
        bundle_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    leftover_temps = [p.name for p in bbase.rglob(".cryptolens_*")]

    gc.collect()
    final_rss = _os_rss_bytes()
    rss_samples.append(final_rss)
    peak_rss = max(rss_samples)
    rss_delta_mb = round((final_rss - baseline_rss) / (1024 * 1024), 3)

    return {
        "os_platform": sys.platform,
        "rss_measurement_method": "Win32 GetProcessMemoryInfo WorkingSetSize" if sys.platform == "win32" else "/proc/self/status VmRSS",
        "baseline_rss_bytes": baseline_rss,
        "peak_rss_bytes": peak_rss,
        "final_rss_bytes": final_rss,
        "net_rss_delta_mb": rss_delta_mb,
        "image_cycles": len(img_latencies_ms),
        "image_median_ms": round(statistics.median(img_latencies_ms), 2),
        "image_max_ms": round(max(img_latencies_ms), 2),
        "video_cycles": len(vid_latencies_ms),
        "video_median_ms": round(statistics.median(vid_latencies_ms), 2),
        "video_max_ms": round(max(vid_latencies_ms), 2),
        "bundle_cycles": len(bundle_latencies_ms),
        "bundle_median_ms": round(statistics.median(bundle_latencies_ms), 2),
        "leftover_staging_temp_files": leftover_temps,
        "passed": len(leftover_temps) == 0 and baseline_rss > 0 and final_rss > 0,
    }


def main() -> None:
    cli = _get_cli()
    with tempfile.TemporaryDirectory(prefix="cryptolens_m11_diff_") as td:
        tmp_dir = Path(td)
        diff = run_differential_suite(cli, tmp_dir)
        endur = run_endurance_benchmark(cli, tmp_dir)

    out_dir = ROOT / "reports" / "mission-11"
    out_dir.mkdir(parents=True, exist_ok=True)
    diff_doc = {
        "schema_version": "cryptolens.differential_verification.v1",
        "mission": "Mission 11 BASTION",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        **diff,
    }
    endur_doc = {
        "schema_version": "cryptolens.endurance_benchmark.v1",
        "mission": "Mission 11 BASTION",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        **endur,
    }
    (out_dir / "differential-verification-results.json").write_text(json.dumps(diff_doc, indent=2), encoding="utf-8")
    (out_dir / "endurance-testing-results.json").write_text(json.dumps(endur_doc, indent=2), encoding="utf-8")
    print(json.dumps({"differential_passed": diff["all_passed"], "endurance_passed": endur["passed"], "net_rss_delta_mb": endur["net_rss_delta_mb"]}))
    if not (diff["all_passed"] and endur["passed"]):
        sys.exit(1)


if __name__ == "__main__":
    main()
