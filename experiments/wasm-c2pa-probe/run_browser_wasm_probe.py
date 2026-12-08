"""Runs the real browser WASM C2PA verification probe inside headless Chrome (M02-T16)."""

from __future__ import annotations

import functools
import http.server
import json
import re
import subprocess
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROBE_DIR = Path(__file__).resolve().parent
ADV_DIR = ROOT / "experiments/c2pa-adversarial"
OUT_JSON = PROBE_DIR / "wasm_probe_results.json"
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


class MultiRootHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean.startswith("/fixtures/") or clean.startswith("/anchors/"):
            return str(ADV_DIR / clean.lstrip("/"))
        return str(PROBE_DIR / clean.lstrip("/"))

    def log_message(self, format, *args):
        return


def main() -> None:
    wasm_file = PROBE_DIR / "pkg" / "cryptolens_wasm_probe_bg.wasm"
    assert wasm_file.exists(), f"Missing built wasm binary: {wasm_file}"
    assert CHROME.exists(), f"Missing Chrome binary: {CHROME}"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MultiRootHandler)
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        proc = subprocess.run(
            [
                str(CHROME),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--virtual-time-budget=6000",
                "--dump-dom",
                f"http://127.0.0.1:{port}/index.html",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        server.shutdown()
        server.server_close()

    m_status = re.search(r'<div id="status">([^<]+)</div>', proc.stdout)
    m_res = re.search(r'<pre id="result">(.*?)</pre>', proc.stdout, re.S)
    status = m_status.group(1).strip() if m_status else "MISSING_STATUS"
    raw_res = m_res.group(1).strip() if m_res else "{}"

    out = {
        "schema_version": "1.0.0",
        "chrome_exit_code": proc.returncode,
        "wasm_binary_bytes": wasm_file.stat().st_size,
        "probe_status": status,
        "browser_results": json.loads(raw_res) if status == "DONE" else {"raw": raw_res, "stderr": proc.stderr[:400]},
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"probe_status": status, "wasm_bytes": out["wasm_binary_bytes"], "cases": list(out["browser_results"].keys())}))


if __name__ == "__main__":
    main()
