"""Reproducible cryptographic provenance benchmark harness (M02-T15).

Compares direct Rust SDK binary (cryptolens-fixtures verify & in-process bench),
c2patool 0.29.0 CLI, and c2pa-python 0.39.1 C-FFI across asset sizes and states.
Note: All three backends wrap the upstream c2pa-rs engine rather than independent
C2PA implementations.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
ADV_FIX = ROOT / "experiments/c2pa-adversarial/fixtures"
ANCHOR = ROOT / "experiments/c2pa-adversarial/anchors/research_ca_public.crt"
RUST_BIN = ROOT / "target/release/cryptolens-fixtures.exe"
C2PATOOL = ROOT / "third-party/c2patool/c2patool/c2patool.exe"
OUT_JSON = Path(__file__).resolve().parent / "benchmark_results.json"


def _stats(vals: list[float]) -> dict:
    s = sorted(vals)
    n = len(s)
    p95_idx = min(n - 1, int(0.95 * (n - 1)))
    q25_idx = max(0, int(0.25 * (n - 1)))
    q75_idx = min(n - 1, int(0.75 * (n - 1)))
    return {
        "n": n,
        "median_ms": round(statistics.median(s), 3),
        "p95_ms": round(s[p95_idx], 3),
        "iqr_ms": round(s[q75_idx] - s[q25_idx], 3),
        "min_ms": round(s[0], 3),
        "max_ms": round(s[-1], 3),
    }


def _time_subproc(cmd: list[str], iters: int) -> dict:
    cold_t0 = time.perf_counter()
    p0 = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    cold_ms = round((time.perf_counter() - cold_t0) * 1000.0, 3)

    warm = []
    for _ in range(iters):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        warm.append((time.perf_counter() - t0) * 1000.0)
    return {"cold_ms": cold_ms, "last_exit": p0.returncode, "warm": _stats(warm)}


def _time_python_c2pa(path: Path, anchor_pem: str, iters: int) -> dict:
    settings = c2pa.Settings.from_dict({
        "version": 1,
        "verify": {"verify_after_reading": True, "verify_trust": True, "ocsp_fetch": False, "remote_manifest_fetch": False},
        "trust": {"user_anchors": anchor_pem, "trust_config": "1.3.6.1.5.5.7.3.4"},
    })
    ctx = c2pa.Context(settings)

    def _once():
        r = c2pa.Reader(str(path), context=ctx)
        _ = str(r.get_validation_state())
        _ = r.json()
        r.close()

    t0 = time.perf_counter()
    try:
        _once()
        cold_ok = True
    except Exception:
        cold_ok = False
    cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    warm = []
    for _ in range(iters):
        t1 = time.perf_counter()
        try:
            _once()
        except Exception:
            pass
        warm.append((time.perf_counter() - t1) * 1000.0)
    return {"cold_ms": cold_ms, "cold_ok": cold_ok, "warm": _stats(warm)}


def _make_large_signed_jpeg(tmp: Path) -> tuple[int, Path]:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bench-ca.test")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    lk = ec.generate_private_key(ec.SECP256R1())
    lname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bench-leaf.test")])
    lcert = (
        x509.CertificateBuilder()
        .subject_name(lname).issuer_name(ca_name).public_key(lk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=False, crl_sign=False,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    chain_pem = lcert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    src = tmp / "large_src.jpg"
    dst = tmp / "large_signed.jpg"
    # Deterministic patterned 2048x1536 JPEG (~300-600 KB)
    img = Image.effect_mandelbrot((2048, 1536), (-2.0, -1.5, 1.0, 1.5), 32).convert("RGB")
    img.save(src, format="JPEG", quality=95)
    raw_bytes = src.stat().st_size

    signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, chain_pem, key_pem, None))
    manifest = {
        "claim_generator_info": [{"name": "CRYPTOLENS_Bench", "version": "0.2.0"}],
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
    }
    ctx = c2pa.Context(c2pa.Settings.from_dict({"version": 1, "verify": {"verify_after_sign": False, "ocsp_fetch": False}}))
    with c2pa.Builder(manifest, context=ctx) as b:
        b.sign_file(str(src), str(dst), signer)
    signer.close()
    return raw_bytes, dst


def main() -> None:
    anchor_pem = ANCHOR.read_text(encoding="utf-8")
    iters = 15

    with tempfile.TemporaryDirectory() as tmp:
        large_raw_bytes, large_signed = _make_large_signed_jpeg(Path(tmp))
        large_signed_bytes = large_signed.stat().st_size

        targets = [
            ("unsigned_5kb_jpg", ADV_FIX / "01_unsigned.jpg"),
            ("signed_small_jpg", ADV_FIX / "03_signed_trusted_research.jpg"),
            ("signed_2hop_jpg", ADV_FIX / "34_authorized_edit_2hop.jpg"),
            ("malformed_jumbf_jpg", ADV_FIX / "20_malformed_jumbf.jpg"),
            ("pixel_bomb_45b_png", ADV_FIX / "41_ihdr_pixel_bomb.png"),
            ("signed_large_2048x1536_jpg", large_signed),
        ]

        rows = []
        for label, fpath in targets:
            rust_inproc = subprocess.run(
                [str(RUST_BIN), "bench", "--input", str(fpath), "--iterations", str(iters), "--anchors", str(ANCHOR)],
                capture_output=True, text=True, timeout=60,
            )
            inproc_stats = None
            if rust_inproc.returncode == 0:
                parsed = json.loads(rust_inproc.stdout)
                inproc_stats = {
                    "verify": _stats(parsed["verify_ms"]),
                    "serialize": _stats(parsed["serialize_ms"]),
                    "primary_summary": parsed["primary_summary"],
                }

            rust_cli = _time_subproc([str(RUST_BIN), "verify", "--input", str(fpath), "--anchors", str(ANCHOR)], iters)
            c2patool_cli = _time_subproc([str(C2PATOOL), str(fpath)], iters)
            py_c2pa = _time_python_c2pa(fpath, anchor_pem, iters)

            rows.append({
                "fixture": label,
                "bytes": fpath.stat().st_size,
                "rust_in_process": inproc_stats,
                "rust_cli_subprocess": rust_cli,
                "c2patool_subprocess": c2patool_cli,
                "c2pa_python_in_process": py_c2pa,
            })

    small_unsigned = (ADV_FIX / "01_unsigned.jpg").stat().st_size
    small_signed = (ADV_FIX / "03_signed_trusted_research.jpg").stat().st_size

    out = {
        "schema_version": "1.0.0",
        "environment": {
            "os": platform.platform(),
            "cpu": platform.processor(),
            "python": platform.python_version(),
            "rust_binary": "cryptolens-fixtures 0.2.0 (c2pa 0.92.5 rust_native_crypto)",
            "c2patool": "0.29.0",
            "c2pa_python": "0.39.1",
            "note": "All compared implementations wrap upstream c2pa-rs rather than independent C2PA validators.",
        },
        "signed_size_overhead": {
            "small_jpg_unsigned_bytes": small_unsigned,
            "small_jpg_signed_bytes": small_signed,
            "small_jpg_manifest_overhead_bytes": small_signed - small_unsigned,
            "large_jpg_unsigned_bytes": large_raw_bytes,
            "large_jpg_signed_bytes": large_signed_bytes,
            "large_jpg_manifest_overhead_bytes": large_signed_bytes - large_raw_bytes,
        },
        "benchmarks": rows,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"benchmarked_targets": len(rows), "small_overhead_bytes": small_signed - small_unsigned, "large_overhead_bytes": large_signed_bytes - large_raw_bytes}))


if __name__ == "__main__":
    main()
