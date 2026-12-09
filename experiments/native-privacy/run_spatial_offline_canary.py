"""OS-level native HTTP canary & privacy leak check for spatial-verify-c2pa (`M03-T16`)."""

from __future__ import annotations

import datetime as dt
import http.server
import json
import re
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
OUT_JSON = Path(__file__).resolve().parent / "spatial_canary_results.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    requests_log: list[dict] = []

    def do_GET(self):
        CanaryHandler.requests_log.append({"method": "GET", "path": self.path})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"canary-ok")

    def log_message(self, format, *args):
        return


def main() -> None:
    CanaryHandler.requests_log = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/self-test", timeout=5) as r:
            assert r.status == 200
        assert len(CanaryHandler.requests_log) == 1
        CanaryHandler.requests_log.clear()

        now = dt.datetime.now(dt.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spatial-canary-ca.test")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        lk = ec.generate_private_key(ec.SECP256R1())
        ln = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spatial-canary-leaf.test")])
        lc = (
            x509.CertificateBuilder()
            .subject_name(ln).issuer_name(ca_name)
            .public_key(lk.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .add_extension(x509.AuthorityInformationAccess([
                x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/ocsp-canary"))
            ]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / "src.png"
            signed = tdp / "signed.png"
            proof = tdp / "proof.json"
            anchor = tdp / "ca.crt"
            c_pem = tdp / "chain.pem"
            k_pem = tdp / "key.pem"

            Image.new("RGBA", (64, 64), (50, 120, 180, 255)).save(src, format="PNG")
            anchor.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            c_pem.write_bytes(lc.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
            k_pem.write_bytes(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

            subprocess.run([
                str(RUST_BIN), "spatial-sign", "--input", str(src), "--output", str(signed),
                "--proof-out", str(proof), "--cert", str(c_pem), "--key", str(k_pem),
                "--tile-w", "32", "--tile-h", "32", "--embed-leaves",
            ], check=True)

            epoch = str(int(now.timestamp()))
            proc = subprocess.run([
                str(RUST_BIN), "spatial-verify-c2pa",
                "--candidate", str(src), "--reference", str(signed),
                "--anchors", str(anchor), "--now-epoch", epoch, "--issued-epoch", epoch, "--research-profile",
            ], capture_output=True, text=True, check=True)

            # Confirm zero private key PEMs or local filesystem user paths leak into CLI stdout
            has_key_leak = bool(re.search(r"BEGIN [A-Z ]*PRIVATE KEY", proc.stdout))
            has_path_leak = bool(re.search(r"C:\\Users\\|D:\\Project\\", proc.stdout, re.IGNORECASE))

        out = {
            "schema_version": "1.0.0",
            "canary_self_test_passed": True,
            "observed_outbound_http_requests": len(CanaryHandler.requests_log),
            "private_key_leak_in_report": has_key_leak,
            "local_path_leak_in_report": has_path_leak,
            "stdout_summary": json.loads(proc.stdout)["combined_report"]["primary_summary"],
        }
        OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out))
        assert out["observed_outbound_http_requests"] == 0
        assert not has_key_leak and not has_path_leak
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
