"""M08-T19 / M08-T20: Paired Statistical Benchmarks (Fast-Path & TruFor Variants).

Measures paired wall-clock latencies across:
1. Python four-signal FAST orchestrator vs Native Rust CLI (`cryptolens-fixtures spatial-verify-c2pa`)
   on N=10 deterministic C2PA+spatial signed PNG fixtures.
2. Per-image paired TruFor latency across the 12 dev-corpus items (FP32 default vs FP32 tuned vs INT8 tuned)
   in isolated subprocesses so memory/cache states never contaminate baseline vs candidate runs.
Computes two-sided Wilcoxon signed-rank p-values and deterministic 2,000-sample bootstrap 95% CIs.
"""

from __future__ import annotations

import datetime
import io
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image
from scipy.stats import wilcoxon

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics, prepare_model_layout
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal

_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_CLI = ROOT / "target" / "release" / _EXE
DEV_MANIFEST = ROOT / "datasets" / "mission-08" / "dev-corpus-manifest.json"
OPT_MODELS_DIR = ROOT / "data" / "raw" / "m08_optimized_models"
OUT_JSON = ROOT / "experiments" / "mission-08" / "results" / "paired_runtime_benchmarks.json"


def _bootstrap_ci(vals: list[float], n_boot: int = 2000, seed: int = 20261213) -> dict[str, float]:
    arr = np.asarray(vals, dtype=np.float64)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    meds = np.median(arr[idx], axis=1)
    return {
        "n": int(len(arr)),
        "mean": round(float(np.mean(arr)), 4),
        "median": round(float(np.median(arr)), 4),
        "p95": round(float(np.percentile(arr, 95)), 4),
        "ci95_low": round(float(np.percentile(meds, 2.5)), 4),
        "ci95_high": round(float(np.percentile(meds, 97.5)), 4),
    }


def _gen_ephemeral_pki() -> tuple[bytes, bytes, bytes]:
    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Bench CA")])
    ca_c = (
        x509.CertificateBuilder()
        .subject_name(ca_n)
        .issuer_name(ca_n)
        .public_key(ca_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Bench Leaf")])
    lf_c = (
        x509.CertificateBuilder()
        .subject_name(lf_n)
        .issuer_name(ca_n)
        .public_key(leaf_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_k.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    ca_pem = ca_c.public_bytes(serialization.Encoding.PEM)
    chain_pem = lf_c.public_bytes(serialization.Encoding.PEM) + ca_pem
    key_pem = leaf_k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return ca_pem, chain_pem, key_pem


def bench_fastpath() -> dict[str, Any]:
    ca_pem, chain_pem, key_pem = _gen_ephemeral_pki()
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        ca_p = tdir / "ca.pem"
        chain_p = tdir / "chain.pem"
        key_p = tdir / "key.pem"
        ca_p.write_bytes(ca_pem)
        chain_p.write_bytes(chain_pem)
        key_p.write_bytes(key_pem)
        ca_txt = ca_pem.decode("utf-8")

        items: list[tuple[Path, Path, bytes, dict[str, Any]]] = []
        for idx in range(10):
            arr = np.zeros((128, 128, 3), dtype=np.uint8)
            arr[:, :, 0] = (idx * 23 + 30) % 256
            arr[:, :, 1] = 120
            arr[16:80, 16:80, 2] = 200
            raw_p = tdir / f"raw_{idx}.png"
            Image.fromarray(arr).save(raw_p, format="PNG")
            signed_p = tdir / f"signed_{idx}.png"
            proof_p = tdir / f"proof_{idx}.json"
            proc = subprocess.run(
                [
                    str(RUST_CLI),
                    "spatial-sign",
                    "--input", str(raw_p),
                    "--output", str(signed_p),
                    "--proof-out", str(proof_p),
                    "--cert", str(chain_p),
                    "--key", str(key_p),
                    "--tile-w", "64",
                    "--tile-h", "64",
                    "--embed-leaves",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            _ = proc
            items.append(
                (
                    signed_p,
                    proof_p,
                    signed_p.read_bytes(),
                    json.loads(proof_p.read_text(encoding="utf-8")),
                )
            )

        # Warm one item
        s0, p0, b0, sp0 = items[0]
        _ = analyze_media_four_signal(
            b0,
            filename="warm.png",
            config=OrchestratorConfig(
                enable_c2pa=True,
                enable_spatial=True,
                watermark_mode="none",
                passive_mode="classical",
                research_pki_profile=True,
                trust_anchors_pem=ca_txt,
                spatial_proof_bundle=sp0,
            ),
        )
        subprocess.run(
            [
                str(RUST_CLI),
                "spatial-verify-c2pa",
                "--candidate", str(s0),
                "--reference", str(s0),
                "--proof", str(p0),
                "--anchors", str(ca_p),
                "--research-profile",
            ],
            check=True,
            capture_output=True,
        )

        py_fast_ms: list[float] = []
        rust_cli_ms: list[float] = []
        spatial_cli_ms: list[float] = []
        c2pa_cli_ms: list[float] = []

        for signed_p, proof_p, media_bytes, sp_bundle in items:
            t0 = time.perf_counter()
            res = analyze_media_four_signal(
                media_bytes,
                filename=signed_p.name,
                config=OrchestratorConfig(
                    enable_c2pa=True,
                    enable_spatial=True,
                    watermark_mode="none",
                    passive_mode="classical",
                    research_pki_profile=True,
                    trust_anchors_pem=ca_txt,
                    spatial_proof_bundle=sp_bundle,
                ),
            )
            py_fast_ms.append(round((time.perf_counter() - t0) * 1000.0, 3))
            assert res["fusion_report"]["selective_decision"]["decision"] == "VERIFIED_PROVENANCE"

            t1 = time.perf_counter()
            rproc = subprocess.run(
                [
                    str(RUST_CLI),
                    "spatial-verify-c2pa",
                    "--candidate", str(signed_p),
                    "--reference", str(signed_p),
                    "--proof", str(proof_p),
                    "--anchors", str(ca_p),
                    "--research-profile",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            rust_cli_ms.append(round((time.perf_counter() - t1) * 1000.0, 3))
            parsed = json.loads(rproc.stdout)
            assert parsed["spatial_map"]["mismatching_tile_count"] == 0

        # Also get internal compute-only benchmark on the first signed asset (no subprocess launch overhead)
        s0, _, _, _ = items[0]
        c2pa_bench = json.loads(
            subprocess.check_output(
                [str(RUST_CLI), "bench", "--input", str(s0), "--iterations", "15"],
                text=True,
            )
        )
        sp_bench = json.loads(
            subprocess.check_output(
                [str(RUST_CLI), "spatial-bench", "--input", str(s0), "--iterations", "15", "--tile-w", "64", "--tile-h", "64"],
                text=True,
            )
        )
        c2pa_cli_ms = [float(x) for x in c2pa_bench["verify_ms"]]
        spatial_cli_ms = [float(x) for x in sp_bench["verify_full_ms"]]

        stat_w = wilcoxon(py_fast_ms, rust_cli_ms, zero_method="wilcox")
        speedup = statistics.median(py_fast_ms) / statistics.median(rust_cli_ms)
        return {
            "n_items": len(items),
            "python_orchestrator_fast_classical_ms": _bootstrap_ci(py_fast_ms),
            "rust_cli_spatial_c2pa_wall_ms": _bootstrap_ci(rust_cli_ms),
            "rust_in_process_c2pa_verify_ms": _bootstrap_ci(c2pa_cli_ms),
            "rust_in_process_spatial_verify_ms": _bootstrap_ci(spatial_cli_ms),
            "paired_median_speedup_rust_cli_vs_py": round(speedup, 3),
            "wilcoxon_statistic": float(stat_w.statistic),
            "wilcoxon_p_value": float(stat_w.pvalue),
            "raw_python_fast_ms": py_fast_ms,
            "raw_rust_cli_ms": rust_cli_ms,
        }


def _trufor_worker(mode: str) -> None:
    import onnxruntime as ort  # noqa: PLC0415

    manifest = json.loads(DEV_MANIFEST.read_text(encoding="utf-8"))
    med_items = [x for x in manifest["items"] if x["category"] in ("untampered", "controlled_manipulation")][:12]
    assert len(med_items) == 12
    lock_path = ROOT / "models" / "model-lock.json"
    if mode == "base":
        backend = OfflineForensicOnnxBackend(
            lock_path=lock_path,
            allow_research_models=True,
            intra_op_threads=1,
            enable_cpu_mem_arena=True,
            enable_mem_pattern=True,
            graph_optimization_level="basic",
        )
        sess = None
    elif mode == "tuned":
        backend = OfflineForensicOnnxBackend(
            lock_path=lock_path,
            allow_research_models=True,
            intra_op_threads=4,
            enable_cpu_mem_arena=False,
            enable_mem_pattern=False,
            graph_optimization_level="all",
        )
        sess = None
    elif mode == "int8":
        backend = None
        model_path = OPT_MODELS_DIR / "trufor_research_v1_int8_dyn.onnx"
        so = ort.SessionOptions()
        so.intra_op_num_threads = 4
        so.inter_op_num_threads = 1
        so.enable_cpu_mem_arena = False
        so.enable_mem_pattern = False
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.log_severity_level = 3
        sess = ort.InferenceSession(str(model_path), sess_options=so, providers=["CPUExecutionProvider"])
    else:
        raise ValueError(mode)

    def _run_one(item_path: Path) -> float:
        raw = item_path.read_bytes()
        ext = item_path.suffix.lstrip(".").lower() or "png"
        t0 = time.perf_counter()
        canon = canonicalize_for_forensics(raw)
        if sess is None:
            assert backend is not None
            backend.run_trufor(canon)
        else:
            layout = prepare_model_layout(canon, mode="direct_multiple_pad", align=32)
            inp = np.ascontiguousarray(
                (layout.model_input_rgb.astype(np.float32) / 256.0).transpose(2, 0, 1)[None, :, :, :],
                dtype=np.float32,
            )
            _ = sess.run(None, {"rgb": inp})
        return round((time.perf_counter() - t0) * 1000.0, 3)

    _ = _run_one(ROOT / med_items[0]["local_relpath"])
    times = [_run_one(ROOT / it["local_relpath"]) for it in med_items]
    if backend is not None:
        backend.unload_all()
    print(json.dumps({"mode": mode, "times_ms": times, "stats": _bootstrap_ci(times)}))


def bench_trufor_paired() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for mode in ("base", "tuned", "int8"):
        proc = subprocess.run(
            [sys.executable, __file__, "--worker", mode],
            check=True,
            capture_output=True,
            text=True,
        )
        out[mode] = json.loads(proc.stdout.strip().splitlines()[-1])

    w_tuned = wilcoxon(out["base"]["times_ms"], out["tuned"]["times_ms"], zero_method="wilcox")
    w_int8 = wilcoxon(out["base"]["times_ms"], out["int8"]["times_ms"], zero_method="wilcox")
    w_tuned_int8 = wilcoxon(out["tuned"]["times_ms"], out["int8"]["times_ms"], zero_method="wilcox")

    return {
        "n_paired_images": len(out["base"]["times_ms"]),
        "variants": out,
        "paired_tests": {
            "base_vs_tuned": {
                "median_reduction_pct": round(
                    100.0 * (out["base"]["stats"]["median"] - out["tuned"]["stats"]["median"]) / out["base"]["stats"]["median"],
                    2,
                ),
                "wilcoxon_statistic": float(w_tuned.statistic),
                "wilcoxon_p_value": float(w_tuned.pvalue),
            },
            "base_vs_int8": {
                "median_reduction_pct": round(
                    100.0 * (out["base"]["stats"]["median"] - out["int8"]["stats"]["median"]) / out["base"]["stats"]["median"],
                    2,
                ),
                "wilcoxon_statistic": float(w_int8.statistic),
                "wilcoxon_p_value": float(w_int8.pvalue),
            },
            "tuned_vs_int8": {
                "median_reduction_pct": round(
                    100.0 * (out["tuned"]["stats"]["median"] - out["int8"]["stats"]["median"]) / out["tuned"]["stats"]["median"],
                    2,
                ),
                "wilcoxon_statistic": float(w_tuned_int8.statistic),
                "wilcoxon_p_value": float(w_tuned_int8.pvalue),
            },
        },
    }


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        _trufor_worker(sys.argv[2])
        return 0

    results = {
        "schema_version": "cryptolens.m08_paired_benchmarks.v1",
        "fast_path_paired": bench_fastpath(),
        "trufor_paired_dev12": bench_trufor_paired(),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
