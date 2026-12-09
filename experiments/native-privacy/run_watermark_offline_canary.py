"""Offline Privacy, Network-Egress Canary & Creator Opt-In Guard Audit for Watermarking (`M04-T15`)."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID
import numpy as np
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.evidence import ExecutionEnvironment
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile
from cryptolens_ref.watermark import (
    OfflineProvenanceRegistry,
    OfflineTrustMarkOnnxBackend,
    generate_random_locator_payload,
    normalize_watermark_observations,
)

OUT_JSON = Path(__file__).resolve().parent / "watermark_canary_results.json"


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    requests_log: list[dict] = []

    def do_GET(self):
        CanaryHandler.requests_log.append({"method": "GET", "path": self.path})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format, *args):
        return


def main() -> int:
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

        import c2pa

        now = dt.datetime.now(dt.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wm-canary-ca.test")])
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
        ln = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wm-canary-leaf.test")])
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
                x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(f"http://127.0.0.1:{port}/ocsp-canary")),
            ]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        chain_pem = lc.public_bytes(serialization.Encoding.PEM) + ca_pem.encode("utf-8")
        key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

        # Offline ONNX load + encode + opt-in check
        tm = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT)
        rng = np.random.default_rng(42)
        cover = Image.fromarray(rng.integers(40, 210, (256, 256, 3), dtype=np.uint8), mode="RGB")
        payload = generate_random_locator_payload(1, 1)

        opt_in_enforced = False
        try:
            tm.encode(cover, payload, creator_opt_in=False)
        except ValueError:
            opt_in_enforced = True

        stego = tm.encode(cover, payload, creator_opt_in=True)
        wm_buf = io.BytesIO()
        stego.save(wm_buf, format="PNG")
        wm_bytes = wm_buf.getvalue()

        manifest = {
            "claim_generator_info": [{"name": "CanarySigner", "version": "1.0"}],
            "assertions": [
                {"label": "c2pa.actions.v2", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"}]}},
                {"label": "c2pa.soft-binding", "data": {"alg": "com.adobe.trustmark.Q", "blocks": [{"scope": {}, "value": payload.c2pa_soft_binding_value}]}},
            ],
        }
        signer = c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, chain_pem, key_pem, None)
        ctx = c2pa.Context(c2pa.Settings.from_dict({"version": 1, "verify": {"verify_after_sign": False, "ocsp_fetch": False, "remote_manifest_fetch": False}}))
        with c2pa.Signer.from_info(signer) as s_obj, c2pa.Builder(manifest, context=ctx) as b_obj:
            out_buf = io.BytesIO()
            b_obj.sign(s_obj, "image/png", io.BytesIO(wm_bytes), out_buf)
            signed_bytes = out_buf.getvalue()

        with tempfile.TemporaryDirectory() as td:
            reg = OfflineProvenanceRegistry(Path(td) / "reg")
            reg_opt_enforced = False
            (Path(td) / "reg" / "manifests").mkdir(parents=True, exist_ok=True)
            (Path(td) / "reg" / "manifests" / "ref.png").write_bytes(signed_bytes)
            try:
                reg.register_record(
                    payload=payload,
                    watermark_algorithm="com.adobe.trustmark.Q",
                    watermark_model_version=tm.model_version,
                    watermark_model_sha256=tm.decoder_sha256,
                    reference_asset_sha256="sha256:" + hashlib.sha256(signed_bytes).hexdigest(),
                    manifest_relpath="manifests/ref.png",
                    creator_opt_in=False,
                )
            except ValueError:
                reg_opt_enforced = True

            reg.register_record(
                payload=payload,
                watermark_algorithm="com.adobe.trustmark.Q",
                watermark_model_version=tm.model_version,
                watermark_model_sha256=tm.decoder_sha256,
                reference_asset_sha256="sha256:" + hashlib.sha256(signed_bytes).hexdigest(),
                manifest_relpath="manifests/ref.png",
                creator_opt_in=True,
            )

            # Decode stripped variant, lookup & verify recovered C2PA offline, normalize & reconcile
            cand_buf = io.BytesIO()
            Image.open(io.BytesIO(signed_bytes)).convert("RGB").save(cand_buf, format="JPEG", quality=90)
            cand_bytes = cand_buf.getvalue()
            cand_id = "sha256:" + hashlib.sha256(cand_bytes).hexdigest()
            dec = tm.decode(Image.open(io.BytesIO(cand_bytes)))
            lu = reg.lookup(dec.payload)
            rec = reg.verify_recovered_record(lu.records[0], candidate_asset_sha256=cand_id, trust_anchors_pem=ca_pem)
            obs = normalize_watermark_observations(
                asset_id=cand_id,
                decode_result=dec,
                lookup_result=lu,
                recovered_result=rec,
                policy_version="1.0.0",
                env=ExecutionEnvironment("offline_strict", False, "python-canary"),
            )
            rep = reconcile(obs, PolicyConfig(policy_version="1.0.0", mode="offline_strict"))
            rep_txt = json.dumps(rep)

        private_leak = bool("BEGIN PRIVATE KEY" in rep_txt or "BEGIN EC PRIVATE KEY" in rep_txt)
        local_path_leak = bool(re.search(r"[A-Za-z]:\\\\|Aaryan|/tmp/", rep_txt))
        out = {
            "schema_version": "1.0.0",
            "canary_self_test_passed": True,
            "observed_outbound_http_requests": len(CanaryHandler.requests_log),
            "creator_opt_in_encode_enforced": opt_in_enforced,
            "creator_opt_in_registry_enforced": reg_opt_enforced,
            "private_key_leak_in_report": private_leak,
            "local_path_leak_in_report": local_path_leak,
            "reconciled_primary_summary": rep["primary_summary"],
        }
        OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2))
        return 0
    finally:
        srv.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
