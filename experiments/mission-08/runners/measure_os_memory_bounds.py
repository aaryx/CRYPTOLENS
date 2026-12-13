"""M08-T15: Isolated Subprocess OS Peak Working Set & Private Bytes Profiler (Win32 GetProcessMemoryInfo)."""

from __future__ import annotations

import gc
import json
import subprocess
import sys
import tracemalloc
from pathlib import Path
from typing import Any

import onnxruntime as ort
from PIL import Image

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "runners"))

from cache_store import get_process_memory_snapshot  # noqa: E402
from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend  # noqa: E402
from cryptolens_ref.forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer  # noqa: E402
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics  # noqa: E402
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal  # noqa: E402
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend  # noqa: E402

DEV_MANIFEST = ROOT / "datasets" / "mission-08" / "dev-corpus-manifest.json"
OPT_MODELS = ROOT / "data" / "raw" / "m08_optimized_models"
OUT_PATH = ROOT / "experiments" / "mission-08" / "results" / "os_memory_bounds_results.json"


def _run_worker(profile: str) -> None:
    manifest = json.loads(DEV_MANIFEST.read_text(encoding="utf-8"))
    items = manifest["items"]
    signed_item = next(x for x in items if x["category"] == "signed_c2pa")
    splice_item = next(x for x in items if x["category"] == "controlled_manipulation")
    hi_item = next(x for x in items if x["category"] == "high_resolution_peripheral_splice")
    ca_pem = (ROOT / "data" / "raw" / "m08_dev_corpus" / "pki" / "dev_ca.crt").read_text(encoding="utf-8")

    tracemalloc.start()

    if profile == "fast_profile_e2e":
        cfg = OrchestratorConfig(
            enable_c2pa=True,
            enable_spatial=False,
            watermark_mode="none",
            passive_mode="classical",
            trust_anchors_pem=ca_pem,
        )
        _ = analyze_media_four_signal(
            (ROOT / signed_item["local_relpath"]).read_bytes(),
            filename="signed.jpg",
            config=cfg,
            observed_at="2026-12-13T12:00:00Z",
        )
    elif profile == "trustmark_fp32":
        wm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)
        with Image.open(ROOT / signed_item["local_relpath"]) as im:
            _ = wm.decode_raw_logits(im)
    elif profile == "trufor_base_arena":
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=1, enable_cpu_mem_arena=True, enable_mem_pattern=True
        )
        _ = b.run_trufor(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()))
    elif profile == "trufor_tuned_noarena":
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False
        )
        _ = b.run_trufor(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()))
    elif profile == "trufor_int8_noarena":
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False
        )
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 4
        opts.inter_op_num_threads = 1
        opts.enable_cpu_mem_arena = False
        opts.enable_mem_pattern = False
        b._entries = b._load_lock_entries()
        b._sessions["trufor-research-v1"] = ort.InferenceSession(
            str(OPT_MODELS / "trufor_research_v1_int8_dyn.onnx"),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        _ = b.run_trufor(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()))
    elif profile == "trufor_tiled_2048px":
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False
        )
        _ = b.run_trufor_tiled(
            canonicalize_for_forensics((ROOT / hi_item["local_relpath"]).read_bytes()),
            tile_size=512,
            stride=384,
        )
    elif profile == "safire_base_arena":
        b = OfflineForensicOnnxBackend(
            allow_research_models=False, intra_op_threads=1, enable_cpu_mem_arena=True, enable_mem_pattern=True
        )
        _ = b.run_safire_binary(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()), grid_side=6)
    elif profile == "safire_tuned_noarena":
        b = OfflineForensicOnnxBackend(
            allow_research_models=False, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False
        )
        _ = b.run_safire_binary(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()), grid_side=6)
    elif profile == "sequential_unload_tm_plus_trufor":
        wm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)
        with Image.open(ROOT / signed_item["local_relpath"]) as im:
            _ = wm.decode_raw_logits(im)
        del wm
        gc.collect()
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=False, enable_mem_pattern=False
        )
        _ = b.run_trufor(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()))
        b.unload_all()
    elif profile == "simultaneous_tm_plus_trufor":
        wm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT)
        with Image.open(ROOT / signed_item["local_relpath"]) as im:
            _ = wm.decode_raw_logits(im)
        b = OfflineForensicOnnxBackend(
            allow_research_models=True, intra_op_threads=4, enable_cpu_mem_arena=True, enable_mem_pattern=True
        )
        _ = b.run_trufor(canonicalize_for_forensics((ROOT / splice_item["local_relpath"]).read_bytes()))
    else:
        raise ValueError(f"Unknown profile {profile}")

    _, py_peak = tracemalloc.get_traced_memory()
    os_mem = get_process_memory_snapshot()
    print(
        json.dumps(
            {
                "profile": profile,
                "tracemalloc_peak_mb": round(py_peak / (1024 * 1024), 3),
                "os_memory": os_mem,
            }
        )
    )


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
        _run_worker(sys.argv[2])
        return

    profiles = [
        "fast_profile_e2e",
        "trustmark_fp32",
        "trufor_base_arena",
        "trufor_tuned_noarena",
        "trufor_int8_noarena",
        "trufor_tiled_2048px",
        "safire_base_arena",
        "safire_tuned_noarena",
        "sequential_unload_tm_plus_trufor",
        "simultaneous_tm_plus_trufor",
    ]
    out: dict[str, Any] = {}
    for prof in profiles:
        print(f"Measuring OS memory: {prof} ...", flush=True)
        res = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--worker", prof],
            check=True,
            capture_output=True,
            text=True,
        )
        out[prof] = json.loads(res.stdout.strip().splitlines()[-1])

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps({"schema_version": "cryptolens.m08_os_memory.v1", "profiles": out}, indent=2), encoding="utf-8")
    print(f"Saved OS Peak RSS profiles -> {OUT_PATH}")


if __name__ == "__main__":
    main()
