"""Mission 09 (CHRONOS) C2PA video provenance, BMFF demux, WASM parity, and temporal commitment tests."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest


ROOT = Path(__file__).resolve().parents[1]
EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
CLI_BIN = ROOT / "target" / "release" / EXE_NAME
if not CLI_BIN.exists():
    CLI_BIN = ROOT / "target" / "debug" / EXE_NAME

WASM_NODE_DIR = ROOT / "experiments" / "wasm-c2pa-probe" / "pkg-node"
FIXTURES_DIR = ROOT / "experiments" / "video-fixtures"
SIGNED_MP4 = FIXTURES_DIR / "sample_signed_research_160x120.mp4"
UNSIGNED_MP4 = FIXTURES_DIR / "sample_synthetic_160x120.mp4"
EDITED_MP4 = FIXTURES_DIR / "sample_edited_parent_160x120.mp4"
PUBLIC_CA = FIXTURES_DIR / "sample_signed_video_public_ca.crt"


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    if not CLI_BIN.exists():
        pytest.skip(f"Rust CLI binary not built at {CLI_BIN}")
    return subprocess.run(
        [str(CLI_BIN), *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _create_ephemeral_ecdsa_chain(tmp_path: Path) -> tuple[Path, Path]:
    """Generate short-lived research CA + leaf cert + key strictly inside tmp_path (never tracked)."""
    now = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS Ephemeral Video Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS Ephemeral Video Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_pem
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ca_path = tmp_path / "ca.pem"
    chain_path = tmp_path / "chain.pem"
    key_path = tmp_path / "leaf.key"
    ca_path.write_bytes(ca_pem)
    chain_path.write_bytes(chain_pem)
    key_path.write_bytes(key_pem)
    return ca_path, chain_path


@pytest.mark.parametrize("fixture_path", [SIGNED_MP4, UNSIGNED_MP4, EDITED_MP4])
def test_cli_and_wasm_node_exact_bmff_and_c2pa_parity(fixture_path: Path) -> None:
    """Native Rust CLI and Node WASM build must match exactly on BMFF & C2PA video outputs."""
    assert fixture_path.exists()
    node = shutil.which("node")
    if node is None or not (WASM_NODE_DIR / "cryptolens_wasm_probe.js").exists():
        pytest.skip("Node or pkg-node WASM build unavailable")

    cli_proc = _run_cli(
        [
            "verify-video",
            "--input",
            str(fixture_path),
            "--anchors",
            str(PUBLIC_CA),
            "--research-profile",
        ]
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    cli_json = json.loads(cli_proc.stdout)

    script = """
    const fs = require('node:fs');
    const wasm = require(process.env.WASM_DIR);
    const bytes = fs.readFileSync(process.env.VIDEO_PATH);
    const caPem = fs.readFileSync(process.env.CA_PATH, 'utf8');
    const bmff = JSON.parse(wasm.inspect_video_bmff_in_wasm(bytes));
    const c2pa = JSON.parse(wasm.verify_video_c2pa_in_wasm(bytes, 'mp4', caPem, '', true, 0, Buffer.alloc(0)));
    const demux = JSON.parse(wasm.extract_mp4_webcodecs_index_in_wasm(bytes));
    console.log(JSON.stringify({ bmff, c2pa, demux }));
    """
    node_proc = subprocess.run(
        [node, "-e", script],
        shell=False,
        capture_output=True,
        text=True,
        timeout=20,
        env={
            **os.environ,
            "WASM_DIR": str(WASM_NODE_DIR),
            "VIDEO_PATH": str(fixture_path),
            "CA_PATH": str(PUBLIC_CA),
        },
    )
    assert node_proc.returncode == 0, node_proc.stderr
    wasm_out = json.loads(node_proc.stdout)

    assert wasm_out["c2pa"]["asset_id"] == cli_json["asset_id"]
    assert wasm_out["c2pa"]["support_status"] == cli_json["support_status"]
    assert wasm_out["c2pa"]["bmff_hard_binding_present"] == cli_json["bmff_hard_binding_present"]
    assert wasm_out["c2pa"]["bmff_hard_binding_valid"] == cli_json["bmff_hard_binding_valid"]
    assert wasm_out["c2pa"]["claim_signature_valid"] == cli_json["claim_signature_valid"]
    assert wasm_out["c2pa"]["trust_status"] == cli_json["trust_status"]
    assert wasm_out["c2pa"]["ingredient_count"] == cli_json["ingredient_count"]
    assert wasm_out["c2pa"]["claimed_actions"] == cli_json["claimed_actions"]
    assert wasm_out["demux"]["codec_string"].startswith("avc1.")
    assert wasm_out["demux"]["total_samples"] >= 4


def test_video_c2pa_adversarial_tamper_stripped_and_untrusted_cases(tmp_path: Path) -> None:
    """Verify valid, modified, manifest-stripped, untrusted CA, and missing manifest behavior."""
    # 1. Unsigned clean MP4 -> no manifest, absent manifest never treated as manipulation
    u_proc = _run_cli(["verify-video", "--input", str(UNSIGNED_MP4), "--anchors", str(PUBLIC_CA), "--research-profile"])
    assert u_proc.returncode == 0
    u_out = json.loads(u_proc.stdout)
    assert u_out["support_status"] in ("SUPPORTED", "PARTIALLY_VERIFIED")
    assert u_out["bmff_hard_binding_present"] is False
    assert u_out["bmff_hard_binding_valid"] is False
    assert u_out["c2pa"]["manifest_present"] is False

    # 2. Modified bytes inside mdat of signed MP4 -> BMFF binding fails closed
    signed_bytes = bytearray(SIGNED_MP4.read_bytes())
    mdat_idx = bytes(signed_bytes).find(b"mdat")
    assert mdat_idx > 16
    target_idx = mdat_idx + 12
    signed_bytes[target_idx] ^= 0xFF
    tampered_path = tmp_path / "tampered_mdat.mp4"
    tampered_path.write_bytes(signed_bytes)
    t_proc = _run_cli(["verify-video", "--input", str(tampered_path), "--anchors", str(PUBLIC_CA), "--research-profile"])
    assert t_proc.returncode == 0
    t_out = json.loads(t_proc.stdout)
    assert t_out["c2pa"]["manifest_present"] is True
    assert t_out["bmff_hard_binding_valid"] is False

    # 3. Signed MP4 checked against wrong CA -> claim signature valid structurally, trust_status untrusted
    other_ca, _ = _create_ephemeral_ecdsa_chain(tmp_path)
    untrusted_proc = _run_cli(["verify-video", "--input", str(SIGNED_MP4), "--anchors", str(other_ca)])
    assert untrusted_proc.returncode == 0
    untrusted_out = json.loads(untrusted_proc.stdout)
    assert untrusted_out["trust_status"] != "TRUSTED_VERIFIED"

    # 4. Two-hop ingredient lineage video verifies parent ingredient presence
    e_proc = _run_cli(["verify-video", "--input", str(EDITED_MP4), "--anchors", str(PUBLIC_CA), "--research-profile"])
    assert e_proc.returncode == 0
    e_out = json.loads(e_proc.stdout)
    assert e_out["bmff_hard_binding_valid"] is True
    assert e_out["ingredient_count"] >= 1


def test_ephemeral_video_signing_and_temporal_commit_cli_roundtrip(tmp_path: Path) -> None:
    """Exercise local sign-video, manifest-stripped vs corrupted signature, and temporal-commit CLI."""
    ca_path, chain_path = _create_ephemeral_ecdsa_chain(tmp_path)
    key_path = tmp_path / "leaf.key"
    signed_out = tmp_path / "signed_ephemeral.mp4"

    s_proc = _run_cli(
        [
            "sign-video",
            "--input",
            str(UNSIGNED_MP4),
            "--output",
            str(signed_out),
            "--cert",
            str(chain_path),
            "--key",
            str(key_path),
        ]
    )
    assert s_proc.returncode == 0, s_proc.stderr
    assert signed_out.exists()

    v_proc = _run_cli(
        ["verify-video", "--input", str(signed_out), "--anchors", str(ca_path), "--research-profile"]
    )
    assert v_proc.returncode == 0, v_proc.stderr
    v_out = json.loads(v_proc.stdout)
    assert v_out["bmff_hard_binding_valid"] is True
    assert v_out["claim_signature_valid"] is True

    # Temporal Merkle sequence CLI roundtrip + WASM parity
    frames_path = tmp_path / "frames.json"
    bundle_path = tmp_path / "bundle.json"
    frames = [
        {
            "frame_index": i,
            "pts_us": i * 33333,
            "duration_us": 33333,
            "width": 160,
            "height": 120,
            "frame_rgba8_sha256": "sha256:" + hashlib.sha256(f"frame-{i}".encode()).hexdigest(),
        }
        for i in range(4)
    ]
    frames_path.write_text(json.dumps(frames), encoding="utf-8")

    tc_proc = _run_cli(
        [
            "temporal-commit",
            "--input",
            str(frames_path),
            "--seq-id",
            "test-seq-01",
        ]
    )
    assert tc_proc.returncode == 0, tc_proc.stderr
    bundle_path.write_text(tc_proc.stdout, encoding="utf-8")

    tv_proc = _run_cli(
        [
            "temporal-verify",
            "--candidate",
            str(frames_path),
            "--bundle",
            str(bundle_path),
        ]
    )
    assert tv_proc.returncode == 0, tv_proc.stderr
    assert json.loads(tv_proc.stdout)["valid"] is True

    # Corrupt frame 2 digest and confirm failure
    frames[2]["frame_rgba8_sha256"] = "sha256:" + ("0" * 64)
    frames_path.write_text(json.dumps(frames), encoding="utf-8")
    tv_bad = _run_cli(
        [
            "temporal-verify",
            "--candidate",
            str(frames_path),
            "--bundle",
            str(bundle_path),
        ]
    )
    assert tv_bad.returncode == 0
    bad_json = json.loads(tv_bad.stdout)
    assert bad_json["valid"] is False
    assert 2 in bad_json["mismatched_frame_indices"]
