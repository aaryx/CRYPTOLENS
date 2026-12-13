"""M08-T07/T09/T10/T11/T17/T21: Reproducible Chrome browser WASM + WebGPU + Offline Privacy verification."""

from __future__ import annotations

import datetime
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"


def _create_ephemeral_pki() -> tuple[bytes, bytes, bytes]:
    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Browser Test CA")])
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
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M08 Browser Signer")])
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


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "standard"
    out_path = ROOT / "experiments" / "mission-08" / "results" / "browser_wasm_webgpu_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cli = ROOT / "target" / "release" / _EXE
    if not cli.exists():
        raise FileNotFoundError(f"Missing release CLI: {cli}")

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        ca_pem, chain_pem, key_pem = _create_ephemeral_pki()
        ca_p = tdir / "ca.crt"
        chain_p = tdir / "chain.pem"
        key_p = tdir / "signer.key"
        ca_p.write_bytes(ca_pem)
        chain_p.write_bytes(chain_pem)
        key_p.write_bytes(key_pem)

        buf = io.BytesIO()
        img = Image.new("RGB", (128, 128), (35, 110, 195))
        for x in range(32, 80):
            for y in range(32, 80):
                img.putpixel((x, y), (210, 65, 45))
        img.save(buf, format="PNG")
        src_p = tdir / "src.png"
        signed_p = tdir / "signed.png"
        proof_p = tdir / "spatial_proof.json"
        src_p.write_bytes(buf.getvalue())

        subprocess.run(
            [
                str(cli),
                "sign",
                "--input",
                str(src_p),
                "--output",
                str(signed_p),
                "--cert",
                str(chain_p),
                "--key",
                str(key_p),
            ],
            check=True,
        )
        proof_txt = subprocess.run(
            [str(cli), "spatial-commit", "--input", str(signed_p), "--tile-w", "32", "--tile-h", "32"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        proof_p.write_text(proof_txt, encoding="utf-8")

        native_c2pa = json.loads(
            subprocess.run(
                [str(cli), "verify", "--input", str(signed_p), "--anchors", str(ca_p), "--research-profile"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        native_spatial = json.loads(
            subprocess.run(
                [str(cli), "spatial-verify", "--candidate", str(signed_p), "--proof", str(proof_p)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )

        env = dict(os.environ)
        env["CRYPTOLENS_SIGNED_PNG"] = str(signed_p)
        env["CRYPTOLENS_CA_PEM"] = str(ca_p)
        env["CRYPTOLENS_SPATIAL_PROOF"] = str(proof_p)

        node = shutil.which("node")
        if not node:
            raise RuntimeError("node executable not found")
        res = subprocess.run(
            [node, str(ROOT / "web" / "scripts" / "run_browser_suite.mjs"), mode],
            cwd=str(ROOT / "web"),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        browser_data = json.loads(res.stdout)

        # Verify exact native-vs-browser parity in every run
        for r in browser_data["runs"]:
            assert r["externalRequestsCount"] == 0, f"External request detected: {r['externalRequests']}"
            assert r["consoleErrors"] == [], f"Console errors: {r['consoleErrors']}"
            assert r["pageErrors"] == [], f"Page errors: {r['pageErrors']}"
            assert r["malformedOut"]["rejected"] is True
            assert r["malformedOut"]["xssTriggered"] is False
            assert r["cancelTest"]["cancelledCorrectly"] is True
            sv = r["signedVerifyOut"]
            assert sv["skipped"] is False
            assert sv["c2pa"] == native_c2pa, "Browser C2PA output diverged from Native Rust!"
            assert sv["spatial"] == native_spatial, "Browser Spatial output diverged from Native Rust!"

        report = {
            "mode": mode,
            "native_browser_parity_verified": True,
            "browser_runs": browser_data["runs"],
        }
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Verified {len(browser_data['runs'])} Chrome browser runs with exact native parity -> {out_path}")


if __name__ == "__main__":
    main()
