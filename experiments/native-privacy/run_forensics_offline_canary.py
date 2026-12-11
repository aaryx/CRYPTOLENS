"""M05-T16 Offline Zero-Egress Privacy Canary for Passive Image Forensics."""

from __future__ import annotations

import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.classical import CopyMoveOrbAnalyzer, ElaAnalyzer, JpegBlockAnalyzer, LocalFrequencyAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization, paint_state_overlay
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.forensics.reporting import build_localization_report, localization_to_evidence_record
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile

from PIL import Image

OUT_JSON = Path(__file__).resolve().parent / "forensics_privacy_canary.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    request_count = 0

    def do_GET(self) -> None:
        _CountingHandler.request_count += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"forbidden")

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> int:
    _CountingHandler.request_count = 0
    server = http.server.HTTPServer(("127.0.0.1", 0), _CountingHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    socket_attempts: list[Any] = []
    orig_create_conn = socket.create_connection

    def _blocked_create_conn(address, *args, **kwargs):
        socket_attempts.append(address)
        raise OSError(f"CRYPTOLENS privacy canary blocked outbound connection to {address}")

    socket.create_connection = _blocked_create_conn
    env = os.environ.copy()
    env["HTTP_PROXY"] = f"http://127.0.0.1:{port}"
    env["HTTPS_PROXY"] = f"http://127.0.0.1:{port}"
    env["HF_HUB_OFFLINE"] = "1"

    stages_ok: dict[str, bool] = {}
    sample_file = sorted((ROOT / "datasets" / "forensics" / "assets").rglob("*fsrc_00_astronaut_splice_q60*"))[0]
    raw_bytes = sample_file.read_bytes()

    try:
        canon = canonicalize_for_forensics(raw_bytes)
        stages_ok["canonicalize_for_forensics"] = True

        pil_img = Image.fromarray(canon.oriented_rgb, mode="RGB")
        _ = ElaAnalyzer().analyze(pil_img, raw_bytes=raw_bytes, image_format=canon.source_format)
        _ = NoiseResidualAnalyzer().analyze(pil_img)
        _ = JpegBlockAnalyzer().analyze(pil_img, raw_bytes=raw_bytes, image_format=canon.source_format)
        _ = LocalFrequencyAnalyzer().analyze(pil_img)
        _ = CopyMoveOrbAnalyzer().analyze(pil_img)
        stages_ok["classical_analyzers_5"] = True

        backend = OfflineForensicOnnxBackend(allow_research_models=True)
        tr_out = backend.run_trufor(canon, align=32)
        stages_ok["trufor_onnx"] = True

        sf_out = backend.run_safire_binary(canon, grid_side=4)
        stages_ok["safire_onnx"] = True

        loc = analyze_passive_localization(canon, tr_out, LocalizationPolicyConfig())
        loc_rep = build_localization_report(loc, mode="offline_strict")
        # Privacy check: ensure host paths never leak into localization JSON
        dumped_loc = json.dumps(loc_rep)
        path_leak = ("CRYPTOLENS" in dumped_loc) or ("Users" in dumped_loc) or ("D:\\" in dumped_loc)
        stages_ok["no_local_path_leak_in_report"] = not path_leak

        _ = paint_state_overlay(canon.oriented_rgb, loc.state_map)
        stages_ok["state_overlay_png"] = True

        ev = localization_to_evidence_record(loc, policy_version="1.0.0")
        py_rec = reconcile([ev], PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
        stages_ok["python_reconcile"] = (py_rec["execution_environment"]["network_egress_allowed"] is False)

        if RUST_BIN.exists():
            with tempfile.TemporaryDirectory() as td:
                rec_p = Path(td) / "ev.json"
                pol_p = Path(td) / "pol.json"
                rec_p.write_text(json.dumps([ev.to_dict()]), encoding="utf-8")
                pol_p.write_text(json.dumps(PolicyConfig(policy_version="1.0.0", mode="offline_strict").to_dict()), encoding="utf-8")
                proc = subprocess.run(
                    [str(RUST_BIN), "reconcile-json", "--input", str(rec_p), "--policy", str(pol_p)],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=True,
                )
                rs_rec = json.loads(proc.stdout)
                stages_ok["rust_reconcile_offline_env"] = (rs_rec["primary_summary"] == py_rec["primary_summary"])
    finally:
        socket.create_connection = orig_create_conn
        server.shutdown()
        server.server_close()

    result = {
        "schema_version": "cryptolens.forensics_privacy_canary.v1",
        "proxy_http_requests_observed": _CountingHandler.request_count,
        "python_socket_connect_attempts": socket_attempts,
        "zero_network_egress_verified": (_CountingHandler.request_count == 0 and len(socket_attempts) == 0 and all(stages_ok.values())),
        "stages": stages_ok,
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["zero_network_egress_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
