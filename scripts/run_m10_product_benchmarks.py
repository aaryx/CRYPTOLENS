"""M10-T33 / M10-T28: Measure real PRISM product latency, memory, bundle sizes, and creator TrustMark pipeline."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.product import run_creator_watermark_and_c2pa_pipeline

_CLI_BIN = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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
    ]


def _run_with_peak_rss(cmd: list[str], cwd: Path = ROOT) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    peak_mb: float | None = None
    out, err = proc.communicate(timeout=60)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if sys.platform == "win32":
        try:
            psapi = ctypes.WinDLL("psapi")
            pmc = _PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            if psapi.GetProcessMemoryInfo(int(proc._handle), ctypes.byref(pmc), pmc.cb):
                peak_mb = round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
        except Exception:
            peak_mb = None
    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mb": peak_mb,
        "stdout_bytes": len(out.encode("utf-8")),
        "stderr": err.strip(),
    }


def _generate_pki(passphrase: bytes) -> tuple[bytes, bytes, bytes]:
    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS PRISM Bench CA")])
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
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS PRISM Bench Creator")])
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
    return (
        ca_c.public_bytes(serialization.Encoding.PEM),
        lf_c.public_bytes(serialization.Encoding.PEM) + ca_c.public_bytes(serialization.Encoding.PEM),
        leaf_k.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase),
        ),
    )


def main() -> None:
    out_dir = ROOT / "experiments" / "mission-10"
    out_dir.mkdir(parents=True, exist_ok=True)
    cli = ROOT / "target" / "release" / _CLI_BIN
    if not cli.exists():
        raise FileNotFoundError(f"Build release CLI first: {cli}")

    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    signed_jpg = ROOT / "datasets" / "pilot" / "assets" / "src_00_c2pa_signed.jpg"
    signed_mp4 = ROOT / "experiments" / "video-fixtures" / "sample_signed_research_160x120.mp4"
    video_ca = ROOT / "experiments" / "video-fixtures" / "sample_signed_video_public_ca.crt"

    pilot_5 = sorted(
        list((ROOT / "datasets" / "pilot" / "assets").glob("*.png"))
        + list((ROOT / "datasets" / "pilot" / "assets").glob("*.jpg"))
    )[:5]

    cli_runs = {
        "cold_help": _run_with_peak_rss([str(cli), "--help"]),
        "capabilities": _run_with_peak_rss([str(cli), "capabilities", "--json"]),
        "inspect_png": _run_with_peak_rss([str(cli), "inspect", str(clean_png), "--json"]),
        "verify_clean_png_fast": _run_with_peak_rss([str(cli), "verify", str(clean_png), "--profile", "fast", "--json"]),
        "verify_signed_jpg_balanced": _run_with_peak_rss(
            [str(cli), "verify", str(signed_jpg), "--profile", "balanced", "--research-profile", "--json"]
        ),
        "verify_signed_mp4_balanced": _run_with_peak_rss(
            [str(cli), "verify", str(signed_mp4), "--profile", "balanced", "--research-profile", "--anchors", str(video_ca), "--json"]
        ),
        "batch_5_images": _run_with_peak_rss(
            [str(cli), "batch", *[str(p) for p in pilot_5], "--json"]
        ),
    }

    # Measure artifact footprints
    ext_dist = ROOT / "web" / "extension-dist"
    ext_bytes = sum(p.stat().st_size for p in ext_dist.rglob("*") if p.is_file()) if ext_dist.exists() else 0
    wasm_path = ext_dist / "vendor" / "cryptolens-wasm" / "cryptolens_wasm_probe_bg.wasm"
    lock_doc = json.loads((ROOT / "models" / "model-lock.json").read_text(encoding="utf-8"))
    model_sizes = {}
    for entry in lock_doc.get("artifacts", []):
        p = ROOT / entry["local_path"]
        key = f"{entry.get('model_id', entry.get('role'))}:{entry.get('role')}"
        model_sizes[key] = round(p.stat().st_size / (1024 * 1024), 2) if p.exists() else None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        pass_val = "prism-bench-pass!"
        ca_pem, chain_pem, enc_key = _generate_pki(pass_val.encode("utf-8"))
        ca_p = td_p / "ca.pem"
        cert_p = td_p / "cert.pem"
        key_p = td_p / "enc.pem"
        ca_p.write_bytes(ca_pem)
        cert_p.write_bytes(chain_pem)
        key_p.write_bytes(enc_key)
        src_p = td_p / "creator_src.png"
        Image.open(clean_png).convert("RGB").resize((256, 256)).save(src_p, format="PNG")
        os.environ["CRYPTOLENS_BENCH_KEY_PASS"] = pass_val
        has_tm = (ROOT / "models" / "trustmark_Q_enc.onnx").exists() and (ROOT / "models" / "trustmark_Q_dec.onnx").exists()
        t_c0 = time.perf_counter()
        cres = run_creator_watermark_and_c2pa_pipeline(
            input_image=src_p,
            work_dir=td_p / "work",
            cert_pem=cert_p,
            key_pem=key_p,
            passphrase_env="CRYPTOLENS_BENCH_KEY_PASS",
            anchors_pem=ca_p,
            embed_spatial=True,
            test_credential=True,
            allow_classical_fallback=not has_tm,
            cli_path=cli,
            run_transform_suite=True,
        )
        creator_total_ms = round((time.perf_counter() - t_c0) * 1000.0, 2)
        del os.environ["CRYPTOLENS_BENCH_KEY_PASS"]

    creator_doc = {
        "schema_version": "cryptolens.creator_watermark_validation.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "watermark_backend": cres.watermark_backend,
        "locator_hex": cres.locator_hex,
        "psnr_db": cres.psnr_db,
        "ssim": cres.ssim,
        "pre_sign_ber": cres.pre_sign_ber,
        "post_sign_ber": cres.post_sign_ber,
        "disagreement_conflict_observed": cres.disagreement_conflict_observed,
        "creator_total_pipeline_ms": creator_total_ms,
        "post_transform_matrix": cres.post_transform_matrix,
    }
    (out_dir / "creator_watermark_validation.json").write_text(json.dumps(creator_doc, indent=2), encoding="utf-8")

    bench_doc = {
        "schema_version": "cryptolens.product_performance_benchmark.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": sys.platform,
        "cli_binary_size_mb": round(cli.stat().st_size / (1024 * 1024), 2),
        "extension_unpacked_size_mb": round(ext_bytes / (1024 * 1024), 2),
        "wasm_probe_size_kb": round(wasm_path.stat().st_size / 1024, 1) if wasm_path.exists() else None,
        "local_model_sizes_mb": model_sizes,
        "cli_measurements": cli_runs,
        "creator_summary": {
            "backend": cres.watermark_backend,
            "total_ms": creator_total_ms,
            "psnr_db": cres.psnr_db,
            "ssim": cres.ssim,
        },
        "limitations": [
            "Single-machine Windows benchmark measurement; Linux CI timings vary cleanly by runner specs.",
            "Discrete hardware WebGPU execution remains BLOCKED / NOT_VERIFIED.",
        ],
    }
    (out_dir / "product_performance_benchmark.json").write_text(json.dumps(bench_doc, indent=2), encoding="utf-8")
    print(json.dumps({"bench_ok": True, "cli_size_mb": bench_doc["cli_binary_size_mb"], "ext_mb": bench_doc["extension_unpacked_size_mb"], "wm_backend": cres.watermark_backend}))


if __name__ == "__main__":
    main()
