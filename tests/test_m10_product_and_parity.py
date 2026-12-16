"""CRYPTOLENS Mission 10 (PRISM) comprehensive product, CLI, schema, parity, creator, privacy & clean-install tests."""

from __future__ import annotations

import datetime
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import jsonschema
import pytest
from PIL import Image

from cryptolens_ref.product import (
    build_python_unified_audit_report,
    run_creator_watermark_and_c2pa_pipeline,
)

ROOT = Path(__file__).resolve().parents[1]
_CLI_BIN = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"
_TEST_PASS = "prism-e2e-test-passphrase!"


def _product_cli() -> Path:
    rel = ROOT / "target" / "release" / _CLI_BIN
    dbg = ROOT / "target" / "debug" / _CLI_BIN
    cli = rel if rel.exists() else dbg
    if not cli.exists():
        pytest.fail(f"Native CLI binary missing at {rel} and {dbg}")
    return cli


def _make_ephemeral_pki(*, passphrase: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    ca_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS PRISM Test CA")])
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
    lf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS PRISM Test Creator")])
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
    enc_alg = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase is not None
        else serialization.NoEncryption()
    )
    ca_pem = ca_c.public_bytes(serialization.Encoding.PEM)
    chain_pem = lf_c.public_bytes(serialization.Encoding.PEM) + ca_pem
    key_pem = leaf_k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        enc_alg,
    )
    return ca_pem, chain_pem, key_pem


def _make_sample_png(width: int = 256, height: int = 256) -> Image.Image:
    im = Image.new("RGB", (width, height), (48, 92, 160))
    px = im.load()
    for y in range(height):
        for x in range(width):
            px[x, y] = ((x * 3 + y) % 255, (y * 2 + 40) % 255, (x + y * 5 + 90) % 255)
    return im


def test_all_draft_2020_12_schemas_valid() -> None:
    schema_files = sorted((ROOT / "schemas").glob("*.schema.json"))
    assert len(schema_files) >= 15
    for sf in schema_files:
        doc = json.loads(sf.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(doc)


def test_cross_surface_parity_and_schema_validation(tmp_path: Path) -> None:
    cli = _product_cli()
    audit_schema = json.loads((ROOT / "schemas" / "audit-report.v1.1.schema.json").read_text(encoding="utf-8"))
    bundle_schema = json.loads((ROOT / "schemas" / "evidence-bundle.v1.schema.json").read_text(encoding="utf-8"))

    clean_png = ROOT / "datasets" / "pilot" / "assets" / "src_00_clean.png"
    signed_jpg = ROOT / "datasets" / "pilot" / "assets" / "src_00_c2pa_signed.jpg"
    signed_mp4 = ROOT / "experiments" / "video-fixtures" / "sample_signed_research_160x120.mp4"
    video_ca = ROOT / "experiments" / "video-fixtures" / "sample_signed_video_public_ca.crt"

    assert clean_png.exists() and signed_jpg.exists() and signed_mp4.exists()

    # 1. Clean PNG: Rust CLI vs Python bridge
    r_clean = subprocess.run(
        [str(cli), "verify", str(clean_png), "--profile", "fast", "--json"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_clean.returncode == 0, r_clean.stderr
    rust_clean = json.loads(r_clean.stdout)
    jsonschema.validate(instance=rust_clean, schema=audit_schema)
    py_clean = build_python_unified_audit_report(clean_png, profile="fast")
    jsonschema.validate(instance=py_clean, schema=audit_schema)
    assert rust_clean["cryptographic_provenance"]["status"] == py_clean["cryptographic_provenance"]["status"] == "missing"
    assert rust_clean["temporal_forensics"]["calibrated_video_score"] is None
    assert py_clean["temporal_forensics"]["calibrated_video_score"] is None

    # 2. Signed JPEG: Rust CLI vs Python bridge + bundle export & tamper check
    bundle_dir = tmp_path / "bundle_signed_jpg"
    r_signed = subprocess.run(
        [
            str(cli),
            "verify",
            str(signed_jpg),
            "--profile",
            "balanced",
            "--research-profile",
            "--bundle-dir",
            str(bundle_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_signed.returncode == 0, r_signed.stderr
    rust_signed = json.loads(r_signed.stdout)
    jsonschema.validate(instance=rust_signed, schema=audit_schema)
    py_signed = build_python_unified_audit_report(signed_jpg, profile="balanced", research_profile=True)
    jsonschema.validate(instance=py_signed, schema=audit_schema)
    assert rust_signed["cryptographic_provenance"]["status"] == py_signed["cryptographic_provenance"]["status"]

    bmanifest = json.loads((bundle_dir / "bundle_manifest.json").read_text(encoding="utf-8"))
    jsonschema.validate(instance=bmanifest, schema=bundle_schema)
    assert bmanifest["source_media"]["media_retained"] is False
    vb = subprocess.run([str(cli), "report", "verify-bundle", str(bundle_dir), "--json"], capture_output=True, text=True, timeout=15)
    assert vb.returncode == 0, vb.stderr

    # Tamper audit_report.json inside bundle and assert fail-closed verification
    rep_file = bundle_dir / "audit_report.json"
    rep_file.write_text(rep_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    vb_bad = subprocess.run([str(cli), "report", "verify-bundle", str(bundle_dir), "--json"], capture_output=True, text=True, timeout=15)
    assert vb_bad.returncode == 4
    assert json.loads(vb_bad.stdout)["all_artifact_hashes_valid"] is False

    # 3. Byte-tampered JPEG triggers exit code 6 under --fail-on-integrity-violation
    tampered_jpg = tmp_path / "tampered.jpg"
    raw_jpg = bytearray(signed_jpg.read_bytes())
    raw_jpg[-20] ^= 0x55
    tampered_jpg.write_bytes(bytes(raw_jpg))
    r_bad = subprocess.run(
        [str(cli), "verify", str(tampered_jpg), "--profile", "fast", "--fail-on-integrity-violation", "--json"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_bad.returncode == 6
    rust_bad = json.loads(r_bad.stdout)
    jsonschema.validate(instance=rust_bad, schema=audit_schema)
    assert rust_bad["cryptographic_provenance"]["status"] == "invalid"

    # 4. Signed MP4 Video: Rust CLI vs Python bridge
    vcmd = [str(cli), "verify", str(signed_mp4), "--profile", "balanced", "--research-profile", "--json"]
    if video_ca.exists():
        vcmd.extend(["--anchors", str(video_ca)])
    r_vid = subprocess.run(vcmd, capture_output=True, text=True, timeout=20)
    assert r_vid.returncode == 0, r_vid.stderr
    rust_vid = json.loads(r_vid.stdout)
    jsonschema.validate(instance=rust_vid, schema=audit_schema)
    py_vid = build_python_unified_audit_report(
        signed_mp4,
        anchors_path=video_ca if video_ca.exists() else None,
        research_profile=True,
        profile="balanced",
    )
    jsonschema.validate(instance=py_vid, schema=audit_schema)
    assert rust_vid["cryptographic_provenance"]["status"] == py_vid["cryptographic_provenance"]["status"]
    assert rust_vid["temporal_forensics"]["calibrated_video_score"] is None
    assert py_vid["temporal_forensics"]["calibrated_video_score"] is None

    # 5. Trusted & expired image C2PA parity (regression for expired-cert status / sig_valid parity)
    adv_valid = ROOT / "experiments" / "c2pa-adversarial" / "fixtures" / "03_signed_trusted_research.jpg"
    adv_anchor = ROOT / "experiments" / "c2pa-adversarial" / "anchors" / "research_ca_public.crt"
    adv_expired = ROOT / "experiments" / "c2pa-adversarial" / "fixtures" / "07_expired_cert_no_tsa.jpg"
    r_val = subprocess.run(
        [str(cli), "verify", str(adv_valid), "--anchors", str(adv_anchor), "--research-profile", "--profile", "fast", "--json"],
        capture_output=True, text=True, timeout=20,
    )
    assert r_val.returncode == 0, r_val.stderr
    rust_val = json.loads(r_val.stdout)
    py_val = build_python_unified_audit_report(adv_valid, anchors_path=adv_anchor, research_profile=True, profile="fast")
    assert rust_val["cryptographic_provenance"]["status"] == py_val["cryptographic_provenance"]["status"] == "valid"
    assert rust_val["cryptographic_provenance"]["claim_signature_valid"] is True
    assert py_val["cryptographic_provenance"]["claim_signature_valid"] is True

    r_exp = subprocess.run(
        [str(cli), "verify", str(adv_expired), "--anchors", str(adv_anchor), "--research-profile", "--profile", "fast", "--json"],
        capture_output=True, text=True, timeout=20,
    )
    assert r_exp.returncode == 0, r_exp.stderr
    rust_exp = json.loads(r_exp.stdout)
    py_exp = build_python_unified_audit_report(adv_expired, anchors_path=adv_anchor, research_profile=True, profile="fast")
    assert rust_exp["cryptographic_provenance"]["status"] == py_exp["cryptographic_provenance"]["status"] == "invalid"
    assert rust_exp["cryptographic_provenance"]["content_binding_status"] == py_exp["cryptographic_provenance"]["content_binding_status"] == "intact"


def test_creator_pipeline_ordered_watermark_encrypted_key_and_transforms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cli = _product_cli()
    ca_pem, chain_pem, enc_key_pem = _make_ephemeral_pki(passphrase=_TEST_PASS.encode("utf-8"))
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "cert_chain.pem"
    key_path = tmp_path / "creator_enc_pkcs8.pem"
    ca_path.write_bytes(ca_pem)
    cert_path.write_bytes(chain_pem)
    key_path.write_bytes(enc_key_pem)

    src_png = tmp_path / "source_capture.png"
    _make_sample_png(256, 256).save(src_png, format="PNG")
    src_sha_before = src_png.read_bytes()

    # Negative check: encrypted PKCS#8 without passphrase env must fail closed
    env_fail = subprocess.run(
        [
            str(cli),
            "creator",
            "sign",
            "--input",
            str(src_png),
            "--output",
            str(tmp_path / "should_not_exist.png"),
            "--cert",
            str(cert_path),
            "--key",
            str(key_path),
            "--test-credential",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert env_fail.returncode != 0
    assert not (tmp_path / "should_not_exist.png").exists()

    monkeypatch.setenv("CRYPTOLENS_TEST_KEY_PASS", _TEST_PASS)
    has_trustmark = (ROOT / "models" / "trustmark_Q_enc.onnx").exists() and (ROOT / "models" / "trustmark_Q_dec.onnx").exists()
    res = run_creator_watermark_and_c2pa_pipeline(
        input_image=src_png,
        work_dir=tmp_path / "work",
        cert_pem=cert_path,
        key_pem=key_path,
        passphrase_env="CRYPTOLENS_TEST_KEY_PASS",
        anchors_pem=ca_path,
        embed_spatial=True,
        test_credential=True,
        allow_classical_fallback=not has_trustmark,
        cli_path=cli,
        run_transform_suite=True,
    )

    # Original asset must remain untouched
    assert src_png.read_bytes() == src_sha_before
    assert res.output_media.exists() and res.output_media != src_png
    assert res.psnr_db >= 25.0
    assert res.ssim >= 0.85
    assert res.post_sign_ber <= 0.05
    assert len(res.post_transform_matrix) == 6
    assert res.disagreement_conflict_observed is True
    assert res.receipt_json["receipt"]["is_test_signature"] is True
    assert res.receipt_json["receipt"]["verification_report"]["cryptographic_provenance"]["status"] == "valid"
    assert res.receipt_json["receipt"]["verification_report"]["spatial_forensics"]["status"] == "executed_no_detection"

    # Also verify receipt evidence bundle passes `report verify-bundle`
    vb = subprocess.run(
        [str(cli), "report", "verify-bundle", str(res.receipt_dir), "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert vb.returncode == 0, vb.stderr


def test_cli_redaction_zero_network_and_batch_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cli = _product_cli()
    nested = tmp_path / "private_case_folder" / "sub_folder"
    nested.mkdir(parents=True)
    img_path = nested / "evidence_shot.png"
    _make_sample_png(96, 96).save(img_path, format="PNG")

    html_out = tmp_path / "audit.html"
    # Default redacted CLI run must hide parent directories in JSON and HTML
    r = subprocess.run(
        [str(cli), "verify", str(img_path), "--json", "--html", str(html_out)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r.returncode == 0, r.stderr
    assert "private_case_folder" not in r.stdout
    rep = json.loads(r.stdout)
    assert rep["redacted"] is True
    assert rep["media"]["source_label"] == "evidence_shot.png"
    html_text = html_out.read_text(encoding="utf-8")
    assert "private_case_folder" not in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.replace("http://www.w3.org", "")

    # Opt-in --no-redact retains path
    r_raw = subprocess.run(
        [str(cli), "verify", str(img_path), "--no-redact", "--json"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_raw.returncode == 0
    assert json.loads(r_raw.stdout)["redacted"] is False

    # Socket network blocker guard on Python bridge
    def _blocked_connect(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network egress attempted during local audit!")

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    py_rep = build_python_unified_audit_report(img_path, redact=True, profile="balanced")
    assert py_rep["media"]["source_label"] == "evidence_shot.png"
    assert py_rep["execution"]["network_egress_allowed"] is False

    # Batch without --recursive rejects un-authorized directory traversal
    r_nonrec = subprocess.run(
        [str(cli), "batch", str(tmp_path / "private_case_folder"), "--json"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_nonrec.returncode == 2
    assert "--recursive" in r_nonrec.stderr

    # Batch with --recursive finds nested image cleanly
    out_batch = tmp_path / "batch_reports"
    csv_out = tmp_path / "batch_summary.csv"
    r_rec = subprocess.run(
        [
            str(cli),
            "batch",
            str(tmp_path / "private_case_folder"),
            "--recursive",
            "--out-dir",
            str(out_batch),
            "--csv",
            str(csv_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r_rec.returncode == 0
    assert json.loads(r_rec.stdout)["processed"] == 1
    assert csv_out.exists()
    assert len(list(out_batch.glob("*.audit.json"))) == 1


def test_clean_environment_cli_install_eight_step_journey(tmp_path: Path) -> None:
    """M10-T35: Copy standalone binary outside repository tree & verify full 8-step user journey."""
    cli = _product_cli()
    install_bin = tmp_path / "isolated_prefix" / "bin"
    install_bin.mkdir(parents=True)
    isolated_cli = install_bin / cli.name
    shutil.copy2(cli, isolated_cli)

    work_cwd = tmp_path / "user_workspace"
    work_cwd.mkdir()
    ca_pem, chain_pem, key_pem = _make_ephemeral_pki()
    ca_p = work_cwd / "ca.pem"
    cert_p = work_cwd / "cert.pem"
    key_p = work_cwd / "key.pem"
    ca_p.write_bytes(ca_pem)
    cert_p.write_bytes(chain_pem)
    key_p.write_bytes(key_pem)

    sample_png = work_cwd / "photo.png"
    _make_sample_png(128, 128).save(sample_png, format="PNG")

    # 1. --version & 2. capabilities
    assert subprocess.run([str(isolated_cli), "--version"], cwd=work_cwd, capture_output=True, text=True, timeout=10).returncode == 0
    caps = subprocess.run([str(isolated_cli), "capabilities", "--json"], cwd=work_cwd, capture_output=True, text=True, timeout=10)
    assert caps.returncode == 0
    assert json.loads(caps.stdout)["network_default"] == "offline_strict"

    # 3. inspect
    insp = subprocess.run([str(isolated_cli), "inspect", str(sample_png), "--json"], cwd=work_cwd, capture_output=True, text=True, timeout=10)
    assert insp.returncode == 0
    assert json.loads(insp.stdout)["format"] == "png"

    # 4. creator prepare + 5. creator sign + receipt bundle
    prep = subprocess.run([str(isolated_cli), "creator", "prepare", "--input", str(sample_png), "--json"], cwd=work_cwd, capture_output=True, text=True, timeout=10)
    assert prep.returncode == 0

    signed_png = work_cwd / "photo_signed.png"
    receipt_dir = work_cwd / "signed_bundle"
    sign = subprocess.run(
        [
            str(isolated_cli),
            "creator",
            "sign",
            "--input",
            str(sample_png),
            "--output",
            str(signed_png),
            "--cert",
            str(cert_p),
            "--key",
            str(key_p),
            "--anchors",
            str(ca_p),
            "--embed-spatial",
            "--test-credential",
            "--receipt-dir",
            str(receipt_dir),
            "--json",
        ],
        cwd=work_cwd,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert sign.returncode == 0, sign.stderr

    # 6. verify signed output + HTML report + bundle
    v_dir = work_cwd / "verify_bundle"
    v_html = work_cwd / "verify.html"
    ver = subprocess.run(
        [
            str(isolated_cli),
            "verify",
            str(signed_png),
            "--anchors",
            str(ca_p),
            "--research-profile",
            "--html",
            str(v_html),
            "--bundle-dir",
            str(v_dir),
            "--json",
        ],
        cwd=work_cwd,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert ver.returncode == 0, ver.stderr
    assert json.loads(ver.stdout)["cryptographic_provenance"]["status"] == "valid"

    # 7. verify-bundle
    vb = subprocess.run([str(isolated_cli), "report", "verify-bundle", str(v_dir), "--json"], cwd=work_cwd, capture_output=True, text=True, timeout=10)
    assert vb.returncode == 0

    # 8. tampered integrity exit code 6
    tampered = work_cwd / "photo_tampered.png"
    raw = bytearray(signed_png.read_bytes())
    raw[-30] ^= 0x1A
    tampered.write_bytes(bytes(raw))
    vbad = subprocess.run(
        [str(isolated_cli), "verify", str(tampered), "--fail-on-integrity-violation", "--json"],
        cwd=work_cwd,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert vbad.returncode == 6
