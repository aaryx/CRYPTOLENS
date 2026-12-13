"""M08-T07: Native Rust vs WebAssembly exact canonical JSON parity tests."""

from __future__ import annotations

import datetime
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

from cryptolens_ref.runtime import ExecutionProfile, RuntimeCapabilityRecord, RuntimeResourceLimits, SchedulerInputDescriptor

ROOT = Path(__file__).resolve().parents[1]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
WASM_NODE_ENTRY = ROOT / "experiments" / "wasm-c2pa-probe" / "pkg-node" / "cryptolens_wasm_probe.js"


def _rust_cli() -> Path:
    rel = ROOT / "target" / "release" / _EXE
    dbg = ROOT / "target" / "debug" / _EXE
    return rel if rel.exists() else dbg


def _generate_ephemeral_pki() -> tuple[bytes, bytes, bytes]:
    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS WASM Parity Test CA")])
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
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS WASM Parity Signer")])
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
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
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


def _make_png(width: int = 96, height: int = 96, color: tuple[int, int, int] = (40, 120, 210)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (width, height), color)
    # Add deterministic spatial block feature
    for x in range(16, 48):
        for y in range(16, 48):
            img.putpixel((x, y), (220, 40, 40))
    img.save(buf, format="PNG")
    return buf.getvalue()


def _node_eval(js_code: str, payload: dict) -> str:
    node = shutil.which("node")
    if not node:
        pytest.skip("node executable not installed")
    res = subprocess.run(
        [node, "-e", js_code],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise AssertionError(f"node failed rc={res.returncode}: stderr={res.stderr}")
    return res.stdout.strip()


def test_native_rust_vs_wasm_c2pa_spatial_reconcile_scheduler_exact_parity(tmp_path: Path) -> None:
    cli = _rust_cli()
    if not cli.exists():
        pytest.skip("Native Rust cryptolens-fixtures CLI binary not built")
    if not WASM_NODE_ENTRY.exists():
        pytest.skip("NodeJS WASM build (experiments/wasm-c2pa-probe/pkg-node) not built")

    ca_pem, chain_pem, key_pem = _generate_ephemeral_pki()
    ca_path = tmp_path / "ca.crt"
    chain_path = tmp_path / "chain.pem"
    key_path = tmp_path / "signer.key"
    ca_path.write_bytes(ca_pem)
    chain_path.write_bytes(chain_pem)
    key_path.write_bytes(key_pem)

    raw_png = _make_png()
    in_png = tmp_path / "source.png"
    signed_png = tmp_path / "signed.png"
    edited_png = tmp_path / "edited.png"
    in_png.write_bytes(raw_png)

    # 1. Native Rust sign -> native verify -> native reconcile_v2
    subprocess.run(
        [
            str(cli),
            "sign",
            "--input",
            str(in_png),
            "--output",
            str(signed_png),
            "--cert",
            str(chain_path),
            "--key",
            str(key_path),
        ],
        check=True,
    )
    native_c2pa_trusted = subprocess.run(
        [str(cli), "verify", "--input", str(signed_png), "--anchors", str(ca_path), "--research-profile"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    native_c2pa_untrusted = subprocess.run(
        [str(cli), "verify", "--input", str(signed_png), "--research-profile"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Run native spatial commit + verify on signed vs edited PNG
    edited_png.write_bytes(_make_png(color=(180, 180, 40)))
    proof_json = tmp_path / "proof.json"
    proof_stdout = subprocess.run(
        [str(cli), "spatial-commit", "--input", str(signed_png), "--tile-w", "32", "--tile-h", "32"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    proof_json.write_text(proof_stdout, encoding="utf-8")
    native_spatial_intact = subprocess.run(
        [str(cli), "spatial-verify", "--candidate", str(signed_png), "--proof", str(proof_json)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    native_spatial_tampered = subprocess.run(
        [str(cli), "spatial-verify", "--candidate", str(edited_png), "--proof", str(proof_json)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Reconcile v2 natively on trusted C2PA observations
    obs_path = tmp_path / "obs.json"
    obs_path.write_text(json.dumps(json.loads(native_c2pa_trusted)["observations"]), encoding="utf-8")
    native_reconcile = subprocess.run(
        [str(cli), "reconcile-v2-json", "--input", str(obs_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Scheduler natively
    sched_req = {
        "profile": ExecutionProfile.BALANCED.value,
        "limits": None,
        "input": {
            "file_bytes": signed_png.stat().st_size,
            "width_px": 96,
            "height_px": 96,
            "active_queue_depth": 0,
            "has_spatial_reference": True,
            "allow_research_models": False,
            "cancelled": False,
        },
        "capabilities": [RuntimeCapabilityRecord.native_cpu_default().to_dict()],
    }
    sched_path = tmp_path / "sched.json"
    sched_path.write_text(json.dumps(sched_req), encoding="utf-8")
    native_sched = subprocess.run(
        [str(cli), "schedule-plan", "--input", str(sched_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # 2. Invoke WASM module on identical inputs via NodeJS
    wasm_out_raw = _node_eval(
        f"""
        const fs = require('node:fs');
        const wasm = require({json.dumps(str(WASM_NODE_ENTRY))});
        const p = JSON.parse(fs.readFileSync(0, 'utf-8'));
        const signedBytes = new Uint8Array(fs.readFileSync(p.signedPath));
        const editedBytes = new Uint8Array(fs.readFileSync(p.editedPath));
        const c2paTrusted = wasm.verify_c2pa_with_options_in_wasm(signedBytes, 'png', p.anchorPem, '', true, 0, new Uint8Array(0));
        const c2paUntrusted = wasm.verify_c2pa_with_options_in_wasm(signedBytes, 'png', '', '', true, 0, new Uint8Array(0));
        const spIntact = wasm.verify_spatial_in_wasm(signedBytes, 'png', p.proofJson);
        const spTampered = wasm.verify_spatial_in_wasm(editedBytes, 'png', p.proofJson);
        const inspected = wasm.inspect_media_in_wasm(signedBytes, 'png', '');
        const rec = wasm.reconcile_v2_in_wasm(p.obsJson, '');
        const sched = wasm.schedule_plan_in_wasm(p.schedJson);
        const malformed = wasm.inspect_media_in_wasm(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0]), 'png', '');
        process.stdout.write(JSON.stringify({{
            c2paTrusted,
            c2paUntrusted,
            spIntact,
            spTampered,
            inspected,
            rec,
            sched,
            malformed
        }}));
        """,
        {
            "signedPath": str(signed_png),
            "editedPath": str(edited_png),
            "anchorPem": ca_pem.decode("utf-8"),
            "proofJson": proof_json.read_text(encoding="utf-8"),
            "obsJson": obs_path.read_text(encoding="utf-8"),
            "schedJson": json.dumps(sched_req),
        },
    )
    wasm_out = json.loads(wasm_out_raw)

    # Exact canonical JSON parity checks
    assert wasm_out["c2paTrusted"] == native_c2pa_trusted
    assert wasm_out["c2paUntrusted"] == native_c2pa_untrusted
    assert wasm_out["spIntact"] == native_spatial_intact
    assert wasm_out["spTampered"] == native_spatial_tampered
    assert wasm_out["rec"] == native_reconcile
    assert wasm_out["sched"] == native_sched

    # Structured malformed check + metadata check
    inspected = json.loads(wasm_out["inspected"])
    assert inspected["width"] == 96
    assert inspected["height"] == 96
    assert inspected["format"] == "png"

    malformed = json.loads(wasm_out["malformed"])
    assert malformed["error"] is True
    assert malformed["code"] == "INGESTION_ERROR"
