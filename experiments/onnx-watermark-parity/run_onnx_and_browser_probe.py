"""ONNX Operator Inspection, Determinism Parity & Headless Chromium WebGPU/WASM Probe (`M04-T13`)."""

from __future__ import annotations

import http.server
import json
from pathlib import Path
import subprocess
import sys
import threading

import numpy as np
import onnx
import onnxruntime as ort
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, generate_random_locator_payload

OUT_DIR = Path(__file__).resolve().parent


def _op_histogram(onnx_path: Path) -> dict:
    model = onnx.load(str(onnx_path), load_external_data=False)
    ops: dict[str, int] = {}
    for node in model.graph.node:
        ops[node.op_type] = ops.get(node.op_type, 0) + 1
    return {
        "ir_version": int(model.ir_version),
        "opsets": [f"{op.domain or 'ai.onnx'}:{op.version}" for op in model.opset_import],
        "node_count": len(model.graph.node),
        "unique_ops": sorted(ops.keys()),
        "op_counts": dict(sorted(ops.items())),
    }


def _run_chrome_webgpu_probe() -> dict:
    chrome_candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ]
    chrome = next((p for p in chrome_candidates if p.exists()), None)
    if chrome is None:
        return {"browser_found": False, "reason": "No Chrome/Edge binary found"}

    html = """<!doctype html>
<html><body><pre id="out">PENDING</pre><script>
(async () => {
  const res = {
    wasm_supported: typeof WebAssembly === 'object',
    wasm_simd_probe: false,
    webgpu_api_present: !!navigator.gpu,
    adapter_acquired: false,
    adapter_info: null,
    is_fallback_adapter: null,
    device_created: false,
    device_lost_wired: false
  };
  try {
    res.wasm_simd_probe = WebAssembly.validate(new Uint8Array([0,97,115,109,1,0,0,0,1,5,1,96,0,1,123,3,2,1,0,10,10,1,8,0,65,0,253,15,253,98,11]));
  } catch (e) {}
  if (navigator.gpu) {
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (adapter) {
        res.adapter_acquired = true;
        const info = adapter.info || (adapter.requestAdapterInfo ? await adapter.requestAdapterInfo() : {});
        res.adapter_info = {
          vendor: info.vendor || null,
          architecture: info.architecture || null,
          device: info.device || null,
          description: info.description || null,
          isFallbackAdapter: !!adapter.isFallbackAdapter
        };
        res.is_fallback_adapter = !!adapter.isFallbackAdapter;
        const dev = await adapter.requestDevice();
        res.device_created = !!dev;
        if (dev && dev.lost) {
          res.device_lost_wired = true;
        }
      }
    } catch (e) {
      res.webgpu_error = String(e);
    }
  }
  document.getElementById('out').textContent = 'PROBE_JSON:' + JSON.stringify(res);
})();
</script></body></html>"""

    probe_html = OUT_DIR / "_probe_webgpu.html"
    probe_html.write_text(html, encoding="utf-8")

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(OUT_DIR), **kwargs)

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        proc = subprocess.run(
            [
                str(chrome),
                "--headless=new",
                "--disable-gpu-sandbox",
                "--virtual-time-budget=3000",
                "--dump-dom",
                f"http://127.0.0.1:{port}/_probe_webgpu.html",
            ],
            capture_output=True,
            text=True,
            timeout=25,
        )
        dom = proc.stdout
        marker = "PROBE_JSON:"
        idx = dom.find(marker)
        if idx != -1:
            end_idx = dom.find("</pre>", idx)
            raw_json = dom[idx + len(marker) : end_idx].strip()
            parsed = json.loads(raw_json)
            parsed["browser_binary"] = chrome.name
            parsed["chrome_exit_code"] = proc.returncode
            return parsed
        return {
            "browser_found": True,
            "browser_binary": chrome.name,
            "chrome_exit_code": proc.returncode,
            "raw_dom_excerpt": dom[:500],
        }
    finally:
        srv.shutdown()
        probe_html.unlink(missing_ok=True)


def main() -> int:
    lock = json.loads((REPO_ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    enc_path = REPO_ROOT / lock["artifacts"][0]["local_path"]
    dec_path = REPO_ROOT / lock["artifacts"][1]["local_path"]

    enc_graph = _op_histogram(enc_path)
    dec_graph = _op_histogram(dec_path)

    # Parity check: intra_op=1 vs intra_op=4 CPUExecutionProvider on real stego images
    backend = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)
    rng = np.random.default_rng(77)
    cover = Image.fromarray(rng.integers(20, 235, (256, 256, 3), dtype=np.uint8), mode="RGB")
    pl = generate_random_locator_payload(1, 1)
    stego = backend.encode(cover, pl, strength=1.0, creator_opt_in=True)

    o1 = ort.SessionOptions()
    o1.intra_op_num_threads = 1
    s1 = ort.InferenceSession(str(dec_path), sess_options=o1, providers=["CPUExecutionProvider"])
    o4 = ort.SessionOptions()
    o4.intra_op_num_threads = 4
    s4 = ort.InferenceSession(str(dec_path), sess_options=o4, providers=["CPUExecutionProvider"])

    arr = np.asarray(stego, dtype=np.float32) / 255.0 * 2.0 - 1.0
    nchw = arr.transpose(2, 0, 1)[None].copy()
    l1 = s1.run(None, {s1.get_inputs()[0].name: nchw})[0]
    l4 = s4.run(None, {s4.get_inputs()[0].name: nchw})[0]

    # Simulate FP16 input precision cast sensitivity
    l_fp16_in = s4.run(None, {s4.get_inputs()[0].name: nchw.astype(np.float16).astype(np.float32)})[0]
    bit_flips_1_vs_4 = int(np.sum((l1 > 0) != (l4 > 0)))
    bit_flips_fp16_in = int(np.sum((l4 > 0) != (l_fp16_in > 0)))

    browser_probe = _run_chrome_webgpu_probe()

    report = {
        "schema_version": "1.0.0",
        "available_ort_providers": ort.get_available_providers(),
        "encoder_graph": enc_graph,
        "decoder_graph": dec_graph,
        "cpu_thread_parity": {
            "max_abs_logit_diff_1_vs_4": round(float(np.max(np.abs(l1 - l4))), 7),
            "bit_flips_1_vs_4": bit_flips_1_vs_4,
            "fp16_input_max_abs_logit_diff": round(float(np.max(np.abs(l4 - l_fp16_in))), 6),
            "fp16_input_bit_flips": bit_flips_fp16_in,
        },
        "browser_webgpu_wasm_probe": browser_probe,
    }
    (OUT_DIR / "onnx_and_browser_probe.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
