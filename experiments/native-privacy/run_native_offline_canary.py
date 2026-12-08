"""OS-level native binary HTTP canary verification for offline_strict execution (M02-T10)."""

from __future__ import annotations

import datetime as dt
import http.server
import json
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
OUT_JSON = Path(__file__).resolve().parent / "native_canary_results.json"
RUST_BIN = ROOT / "target" / "release" / "cryptolens-fixtures.exe"
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / "cryptolens-fixtures.exe"


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    requests_log: list[dict] = []

    def do_GET(self):
        CanaryHandler.requests_log.append({"method": "GET", "path": self.path})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"canary-ok")

    def do_POST(self):
        CanaryHandler.requests_log.append({"method": "POST", "path": self.path})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"canary-ok")

    def log_message(self, format, *args):
        return


def main() -> None:
    assert RUST_BIN.exists(), f"Missing Rust binary: {RUST_BIN}"
    CanaryHandler.requests_log = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # Step 1: Verify canary server actually logs requests (sanity check)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/canary-self-test", timeout=5) as resp:
            assert resp.status == 200
        assert len(CanaryHandler.requests_log) == 1
        CanaryHandler.requests_log.clear()

        now = dt.datetime.now(dt.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "canary-ca.test")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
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
        lname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "canary-leaf.test")])
        lcert = (
            x509.CertificateBuilder()
            .subject_name(lname).issuer_name(ca_name)
            .public_key(lk.public_key()).serial_number(x509.random_serial_number())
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
            .add_extension(
                x509.AuthorityInformationAccess([
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/ocsp"),
                    ),
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/ca.crt"),
                    ),
                ]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        chain_pem = lcert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
        key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / "src.jpg"
            ocsp_jpg = t / "aia_ocsp.jpg"
            remote_jpg = t / "remote_ref.jpg"
            ca_file = t / "ca.crt"
            ca_file.write_bytes(ca_pem)
            Image.new("RGB", (128, 128), (40, 80, 120)).save(src, format="JPEG")

            signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, chain_pem, key_pem, None))
            manifest = {
                "claim_generator_info": [{"name": "CRYPTOLENS_Canary", "version": "0.2.0"}],
                "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
            }
            ctx = c2pa.Context(c2pa.Settings.from_dict({"version": 1, "verify": {"verify_after_sign": False, "ocsp_fetch": False}}))
            with c2pa.Builder(manifest, context=ctx) as b1:
                b1.sign_file(str(src), str(ocsp_jpg), signer)
            with c2pa.Builder(manifest, context=ctx) as b2:
                b2.set_no_embed()
                b2.set_remote_url(f"http://127.0.0.1:{port}/remote.c2pa")
                b2.sign_file(str(src), str(remote_jpg), signer)
            signer.close()

            p_ocsp = subprocess.run(
                [str(RUST_BIN), "verify", "--input", str(ocsp_jpg), "--anchors", str(ca_file)],
                capture_output=True, text=True, timeout=15,
            )
            p_remote = subprocess.run(
                [str(RUST_BIN), "verify", "--input", str(remote_jpg), "--anchors", str(ca_file)],
                capture_output=True, text=True, timeout=15,
            )
            assert p_ocsp.returncode == 0, p_ocsp.stderr
            assert p_remote.returncode == 0, p_remote.stderr

            out_ocsp = json.loads(p_ocsp.stdout)
            out_remote = json.loads(p_remote.stdout)

        canary_hits = list(CanaryHandler.requests_log)
    finally:
        server.shutdown()
        server.server_close()

    res = {
        "schema_version": "1.0.0",
        "rust_binary": str(RUST_BIN.relative_to(ROOT)).replace("\\", "/"),
        "canary_self_test_passed": True,
        "observed_outbound_http_requests": len(canary_hits),
        "canary_hits": canary_hits,
        "aia_ocsp_test_summary": out_ocsp["report"]["primary_summary"],
        "aia_ocsp_signer_trust": out_ocsp["report"]["axes"]["signer_trust"],
        "aia_ocsp_failure_codes": out_ocsp["failure_codes"],
        "aia_ocsp_informational_codes": out_ocsp["informational_codes"],
        "remote_manifest_test_summary": out_remote["report"]["primary_summary"],
        "remote_manifest_provenance_axis": out_remote["report"]["axes"]["provenance_status"],
    }
    OUT_JSON.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
