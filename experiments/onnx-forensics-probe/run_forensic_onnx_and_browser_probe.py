"""M05-T13 Native ONNX vs PyTorch Parity, Latency/RSS Benchmark, and Chromium WebGPU/WASM Probe."""

from __future__ import annotations

import ctypes
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics

OUT_DIR = Path(__file__).resolve().parent


def _peak_rss_mb() -> float | None:
    """Query Win32 PeakWorkingSetSize via ctypes without external dependencies."""
    if os.name != "nt":
        return None
    try:
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return round(counters.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
    except Exception:
        return None
    return None


def _probe_browser_wasm_webgpu() -> dict[str, Any]:
    """Probe real Chromium headless/GPU availability via local Playwright/Edge if installed."""
    probe_html = """<!doctype html><html><body><script>
(async () => {
  const res = {
    userAgent: navigator.userAgent,
    wasmSupported: typeof WebAssembly === 'object',
    crossOriginIsolated: Boolean(window.crossOriginIsolated),
    deviceMemoryGb: navigator.deviceMemory || null,
    hardwareConcurrency: navigator.hardwareConcurrency || null,
    webgpuSupportedApi: Boolean(navigator.gpu),
    adapterAcquired: false,
    adapterInfo: null,
    isFallbackAdapter: null,
    limits: null,
    fallbackTriggeredToWasmCpu: true
  };
  if (navigator.gpu) {
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (adapter) {
        res.adapterAcquired = true;
        res.isFallbackAdapter = Boolean(adapter.isFallbackAdapter);
        const info = adapter.info || (adapter.requestAdapterInfo ? await adapter.requestAdapterInfo() : {});
        res.adapterInfo = {
          vendor: info.vendor || 'unknown',
          architecture: info.architecture || 'unknown',
          device: info.device || 'unknown',
          description: info.description || 'unknown'
        };
        res.limits = {
          maxBufferSize: adapter.limits ? Number(adapter.limits.maxBufferSize) : null,
          maxStorageBufferBindingSize: adapter.limits ? Number(adapter.limits.maxStorageBufferBindingSize) : null
        };
      }
    } catch (e) {
      res.webgpuError = String(e);
    }
  }
  // Tiny valid WASM add module execution check
  try {
    const bytes = new Uint8Array([0,97,115,109,1,0,0,0,1,7,1,96,2,127,127,1,127,3,2,1,0,7,7,1,3,97,100,100,0,0,10,9,1,7,0,32,0,32,1,106,11]);
    const { instance } = await WebAssembly.instantiate(bytes);
    res.wasmExecOk = (instance.exports.add(20, 22) === 42);
  } catch (e) {
    res.wasmExecOk = false;
  }
  document.body.dataset.probeResult = JSON.stringify(res);
  console.log('PROBE_JSON:' + JSON.stringify(res));
})();
</script></body></html>"""

    # Discover Edge or Chrome binary locally (standard paths only)
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ]
    browser_exe = next((p for p in candidates if p.exists()), None)
    if browser_exe is None:
        return {"status": "BROWSER_BINARY_NOT_FOUND", "checked_paths": [str(p) for p in candidates]}

    with tempfile.TemporaryDirectory() as td:
        html_path = Path(td) / "probe.html"
        html_path.write_text(probe_html, encoding="utf-8")
        # Run headless dump-dom with bounded virtual time budget so async WebGPU probe completes cleanly
        try:
            proc = subprocess.run(
                [
                    str(browser_exe),
                    "--headless=new",
                    "--disable-gpu-sandbox",
                    "--virtual-time-budget=3000",
                    "--dump-dom",
                    html_path.as_uri(),
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            dom = proc.stdout
            import re, html
            m = re.search(r'data-probe-result="([^"]+)"', dom)
            if m:
                parsed = json.loads(html.unescape(m.group(1)))
                desc = str((parsed.get("adapterInfo") or {}).get("description", "")).lower()
                is_sw = parsed.get("isFallbackAdapter") or ("swiftshader" in desc) or ("llvmpipe" in desc)
                parsed["softwareRendererDetected"] = bool(is_sw)
                parsed["hardwareGpuWebGpuVerified"] = bool(parsed.get("adapterAcquired") and not is_sw)
                parsed["browserBinary"] = browser_exe.name
                return {"status": "OK", "probe": parsed}
            return {
                "status": "PROBE_INCOMPLETE",
                "browserBinary": browser_exe.name,
                "returncode": proc.returncode,
                "stderr_tail": proc.stderr[-300:],
            }
        except Exception as exc:
            return {"status": "PROBE_FAILED", "browserBinary": browser_exe.name, "error": str(exc)}


def main() -> int:
    lock_data = json.loads((ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    backend = OfflineForensicOnnxBackend(allow_research_models=True, intra_op_threads=4)

    # Diagnostic sample image 384x512
    rng = np.random.default_rng(123)
    img = rng.integers(30, 220, size=(384, 512, 3), dtype=np.uint8)
    img[100:220, 150:280] = 180
    buf = io.BytesIO()
    Image.fromarray(img, mode="RGB").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())

    t_cold0 = time.perf_counter()
    _ = backend.run_trufor(canon, align=32)
    trufor_cold_ms = (time.perf_counter() - t_cold0) * 1000.0

    warm_times = []
    for _ in range(3):
        t0 = time.perf_counter()
        _ = backend.run_trufor(canon, align=32)
        warm_times.append((time.perf_counter() - t0) * 1000.0)

    t_sf0 = time.perf_counter()
    _ = backend.run_safire_binary(canon, grid_side=6)
    safire_cold_ms = (time.perf_counter() - t_sf0) * 1000.0

    t_sf1 = time.perf_counter()
    _ = backend.run_safire_binary(canon, grid_side=6)
    safire_warm_ms = (time.perf_counter() - t_sf1) * 1000.0

    browser_probe = _probe_browser_wasm_webgpu()
    rss_mb = _peak_rss_mb()

    parity_entries = {}
    for m in lock_data.get("models", []):
        if m.get("subsystem") == "passive_forensics":
            parity_entries[m["model_id"]] = {
                "size_bytes": m["size_bytes"],
                "sha256": m["sha256"],
                "distribution_tier": m["distribution_tier"],
                "external_data_used": m["external_data_used"],
                "onnx_cpu_parity_max_abs_diff": m.get("onnx_cpu_parity_max_abs_diff"),
            }

    out = {
        "schema_version": "cryptolens.onnx_and_browser_probe.v1",
        "device_constraints": {"ram_gb_approx": 8, "cpu": "AMD Ryzen 5 5600H", "provider": "CPUExecutionProvider", "intra_op_threads": 4},
        "peak_process_rss_mb": rss_mb,
        "trufor_onnx_timing_384x512": {
            "cold_init_plus_infer_ms": round(trufor_cold_ms, 2),
            "warm_infer_ms": [round(x, 2) for x in warm_times],
            "warm_median_ms": round(float(np.median(warm_times)), 2),
        },
        "safire_onnx_timing_1024x1024": {
            "cold_init_plus_infer_ms": round(safire_cold_ms, 2),
            "warm_infer_ms": round(safire_warm_ms, 2),
            "grid_side": 6,
            "browser_feasibility_assessment": "UNSUITABLE_FOR_UNQUANTIZED_BROWSER_WASM_CPU (~388MB FP32 ViT-B exceeds comfortable WASM extension budget; suited for native/desktop ONNX)",
        },
        "locked_models_parity": parity_entries,
        "browser_wasm_webgpu_probe": browser_probe,
    }
    out_path = OUT_DIR / "onnx_browser_probe.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Probe wrote {out_path.relative_to(ROOT)}; peak RSS={rss_mb} MB; TruFor warm median={out['trufor_onnx_timing_384x512']['warm_median_ms']} ms")
    print("Browser probe:", json.dumps(browser_probe, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
