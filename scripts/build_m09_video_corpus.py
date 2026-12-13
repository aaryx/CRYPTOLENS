"""M09-T24: Deterministic source-disjoint dev & confirmatory short-video benchmark builder.

Generates clips locally into gitignored `data/raw/m09_video_corpus/` and writes an inspectable
manifest with source cluster provenance, licenses, splits, ground-truth intervals, and SHA-256
digests into `datasets/mission-09/video-corpus-manifest.json`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import cv2
import numpy as np
import skimage.data as skdata
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


ROOT = Path(__file__).resolve().parents[1]
OUT_VIDEO_DIR = ROOT / "data" / "raw" / "m09_video_corpus"
MANIFEST_PATH = ROOT / "datasets" / "mission-09" / "video-corpus-manifest.json"
PUBLIC_TEST_CA_OUT = ROOT / "datasets" / "mission-09" / "corpus_test_ca.crt"
EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
CLI_BIN = ROOT / "target" / "release" / EXE_NAME


CONFIRMATORY_SOURCES = [
    ("astronaut", "Public domain (NASA) via scikit-image"),
    ("brick", "CC0 / BSD-3-Clause scikit-image"),
    ("camera", "CC0 / BSD-3-Clause scikit-image"),
    ("cat", "CC0 (Stefan van der Walt) via scikit-image"),
    ("cell", "BSD-3-Clause scikit-image"),
    ("clock", "CC0 / BSD-3-Clause scikit-image"),
    ("coffee", "CC0 (Rachel Michetti) via scikit-image"),
    ("coins", "BSD-3-Clause scikit-image"),
    ("grass", "BSD-3-Clause scikit-image"),
    ("gravel", "BSD-3-Clause scikit-image"),
    ("horse", "BSD-3-Clause scikit-image"),
    ("hubble_deep_field", "Public domain (NASA/ESA) via scikit-image"),
    ("immunohistochemistry", "CC0 via scikit-image"),
    ("moon", "Public domain / scikit-image"),
    ("retina", "CC0 via scikit-image"),
    ("retina_flip_disjoint_placeholder_unused", "unused"),
]
# Use 16 guaranteed distinct natural/scientific sources:
CONFIRMATORY_SOURCES = [
    ("astronaut", "Public domain (NASA) via scikit-image"),
    ("brick", "CC0 / BSD-3-Clause scikit-image"),
    ("camera", "CC0 / BSD-3-Clause scikit-image"),
    ("cat", "CC0 (Stefan van der Walt) via scikit-image"),
    ("cell", "BSD-3-Clause scikit-image"),
    ("clock", "CC0 / BSD-3-Clause scikit-image"),
    ("coffee", "CC0 (Rachel Michetti) via scikit-image"),
    ("coins", "BSD-3-Clause scikit-image"),
    ("grass", "BSD-3-Clause scikit-image"),
    ("gravel", "BSD-3-Clause scikit-image"),
    ("horse", "BSD-3-Clause scikit-image"),
    ("hubble_deep_field", "Public domain (NASA/ESA) via scikit-image"),
    ("immunohistochemistry", "CC0 via scikit-image"),
    ("moon", "Public domain via scikit-image"),
    ("retina", "CC0 (ODRID) via scikit-image"),
    ("rocket", "CC0 (Keith Forbes) via scikit-image"),
]

DEV_SEEDS = [101, 202, 303, 404, 505, 606]


def _sha256_file(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def _create_ephemeral_ca_in_temp(tmp_dir: Path) -> tuple[Path, Path, Path]:
    now = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    ca_k = ec.generate_private_key(ec.SECP256R1())
    ca_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M09 Corpus Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_n)
        .issuer_name(ca_n)
        .public_key(ca_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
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
    leaf_k = ec.generate_private_key(ec.SECP256R1())
    leaf_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRYPTOLENS M09 Corpus Test Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_n)
        .issuer_name(ca_n)
        .public_key(leaf_k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=180))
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_k.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_pem
    key_pem = leaf_k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    PUBLIC_TEST_CA_OUT.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_TEST_CA_OUT.write_bytes(ca_pem)
    chain_p = tmp_dir / "chain.pem"
    key_p = tmp_dir / "leaf.key"
    chain_p.write_bytes(chain_pem)
    key_p.write_bytes(key_pem)
    return PUBLIC_TEST_CA_OUT, chain_p, key_p


def _encode_rgb_mp4(frames_rgb: list[np.ndarray], out_path: Path, fps: float = 15.0, crf: int = 18) -> None:
    h, w, _ = frames_rgb[0].shape
    raw = b"".join(np.ascontiguousarray(f, dtype=np.uint8).tobytes() for f in frames_rgb)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{w}x{h}", "-r", f"{fps}", "-i", "pipe:0",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "8", "-crf", str(crf),
        str(out_path),
    ]
    proc = subprocess.run(cmd, input=raw, shell=False, capture_output=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"ffmpeg failed on {out_path}: {proc.stderr.decode(errors='ignore')}")


def _sign_mp4(src_mp4: Path, out_mp4: Path, chain_p: Path, key_p: Path) -> None:
    proc = subprocess.run(
        [
            str(CLI_BIN),
            "sign-video",
            "--input",
            str(src_mp4),
            "--output",
            str(out_mp4),
            "--cert",
            str(chain_p),
            "--key",
            str(key_p),
        ],
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"sign-video failed on {src_mp4}: {proc.stderr}")


def _to_rgb_base(arr: np.ndarray) -> np.ndarray:
    if arr.ndim == 2:
        rgb = np.stack([arr, arr, arr], axis=2)
    elif arr.shape[2] == 4:
        rgb = arr[:, :, :3]
    else:
        rgb = arr
    if rgb.dtype != np.uint8:
        rgb = np.clip(rgb * 255.0 if rgb.max() <= 1.0 else rgb, 0, 255).astype(np.uint8)
    # Resize to a rich canvas so sliding crop windows capture continuous camera panning
    return cv2.resize(rgb, (320, 240), interpolation=cv2.INTER_AREA)


def _pan_sequence(canvas_rgb: np.ndarray, n_frames: int = 36, out_w: int = 160, out_h: int = 120) -> list[np.ndarray]:
    ch, cw, _ = canvas_rgb.shape
    frames = []
    for i in range(n_frames):
        t = i / max(1, n_frames - 1)
        x0 = int(round((cw - out_w) * t))
        y0 = int(round((ch - out_h) * (0.25 + 0.5 * t)))
        frames.append(canvas_rgb[y0 : y0 + out_h, x0 : x0 + out_w].copy())
    return frames


def _build_procedural_canvas(seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    base = rng.integers(35, 220, size=(240, 320, 3), dtype=np.uint8)
    base = cv2.GaussianBlur(base, (7, 7), 1.8)
    for k in range(5):
        cx, cy = int(rng.integers(40, 280)), int(rng.integers(30, 210))
        color = tuple(int(c) for c in rng.integers(40, 245, size=3))
        cv2.circle(base, (cx, cy), int(rng.integers(14, 34)), color, -1)
    return base


def _build_variants_for_source(
    *,
    split: str,
    cluster_id: str,
    license_note: str,
    base_frames: list[np.ndarray],
    foreign_frame: np.ndarray,
    variants_to_make: list[str],
    chain_p: Path,
    key_p: Path,
) -> list[dict]:
    records = []
    fps = 15.0
    step_us = int(round(1_000_000 / fps))

    for var in variants_to_make:
        out_mp4 = OUT_VIDEO_DIR / split / cluster_id / f"{var}.mp4"
        frames = [f.copy() for f in base_frames]
        label = "clean"
        tamper_type = "none"
        gt_intervals_us: list[tuple[int, int]] = []
        gt_bmff_valid = False
        has_manifest = False

        if var == "clean_unsigned":
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "clean_signed_c2pa":
            raw_p = out_mp4.with_suffix(".raw.mp4")
            _encode_rgb_mp4(frames, raw_p, fps=fps, crf=18)
            _sign_mp4(raw_p, out_mp4, chain_p, key_p)
            raw_p.unlink()
            gt_bmff_valid = True
            has_manifest = True
        elif var == "benign_crf28_recompress":
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=28)
            tamper_type = "benign_crf28"
        elif var == "benign_exposure_fade":
            faded = [
                np.clip(fr.astype(np.float32) * (0.55 + 0.45 * (i / max(1, len(frames) - 1))), 0, 255).astype(np.uint8)
                for i, fr in enumerate(frames)
            ]
            _encode_rgb_mp4(faded, out_mp4, fps=fps, crf=18)
            tamper_type = "benign_exposure_fade"
        elif var == "benign_static_hold":
            for idx in range(14, 20):
                frames[idx] = frames[14].copy()
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
            tamper_type = "benign_static_hold"
        elif var == "attack_segment_splice":
            label = "manipulated"
            tamper_type = "temporal_segment_splice"
            for idx in range(14, 22):
                x0 = (idx - 14) * 8
                frames[idx] = np.roll(foreign_frame, x0, axis=1).copy()
            gt_intervals_us.append((14 * step_us, 22 * step_us))
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "attack_frame_insertion_flash":
            label = "manipulated"
            tamper_type = "short_insertion"
            inv = 255 - foreign_frame
            frames[16] = inv.copy()
            frames[17] = inv.copy()
            gt_intervals_us.append((16 * step_us, 18 * step_us))
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "attack_frame_duplication":
            label = "manipulated"
            tamper_type = "frame_duplication"
            for offset in range(5):
                frames[18 + offset] = frames[6 + offset].copy()
            gt_intervals_us.append((18 * step_us, 23 * step_us))
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "attack_frame_spatial_splice":
            label = "manipulated"
            tamper_type = "spatial_frame_splice"
            rng = np.random.default_rng(777)
            patch = rng.integers(0, 256, size=(56, 56, 3), dtype=np.uint8)
            for idx in range(15, 21):
                frames[idx][32:88, 52:108] = patch
            gt_intervals_us.append((15 * step_us, 21 * step_us))
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "attack_temporal_reorder":
            label = "manipulated"
            tamper_type = "temporal_reorder"
            frames[10:20] = list(reversed(frames[10:20]))
            gt_intervals_us.append((10 * step_us, 20 * step_us))
            _encode_rgb_mp4(frames, out_mp4, fps=fps, crf=18)
        elif var == "attack_c2pa_signed_broken_mdat":
            label = "manipulated"
            tamper_type = "c2pa_bmff_byte_tamper"
            raw_p = out_mp4.with_suffix(".raw.mp4")
            signed_tmp = out_mp4.with_suffix(".signed.mp4")
            _encode_rgb_mp4(frames, raw_p, fps=fps, crf=18)
            _sign_mp4(raw_p, signed_tmp, chain_p, key_p)
            b = bytearray(signed_tmp.read_bytes())
            m_off = bytes(b).find(b"mdat")
            m_len = int.from_bytes(b[m_off - 4 : m_off], "big")
            b[m_off - 4 + m_len - 1] ^= 0x01
            out_mp4.write_bytes(b)
            raw_p.unlink()
            signed_tmp.unlink()
            has_manifest = True
            gt_bmff_valid = False
            gt_intervals_us.append((0, len(frames) * step_us))
        elif var == "attack_c2pa_signed_plus_splice":
            # Signed asset whose visual content had a spliced segment BEFORE signing -> VCF-01!
            label = "manipulated"
            tamper_type = "c2pa_signed_manipulated_conflict"
            for idx in range(14, 21):
                frames[idx] = foreign_frame.copy()
            raw_p = out_mp4.with_suffix(".raw.mp4")
            _encode_rgb_mp4(frames, raw_p, fps=fps, crf=18)
            _sign_mp4(raw_p, out_mp4, chain_p, key_p)
            raw_p.unlink()
            has_manifest = True
            gt_bmff_valid = True
            gt_intervals_us.append((14 * step_us, 21 * step_us))
        else:
            raise ValueError(f"Unknown variant {var}")

        records.append(
            {
                "sample_id": f"{split}/{cluster_id}/{var}",
                "split": split,
                "source_cluster": cluster_id,
                "source_license": license_note,
                "variant": var,
                "rel_path": out_mp4.relative_to(ROOT).as_posix(),
                "sha256": _sha256_file(out_mp4),
                "ground_truth_label": label,
                "tamper_type": tamper_type,
                "has_c2pa_manifest": has_manifest,
                "c2pa_bmff_valid": gt_bmff_valid,
                "gt_intervals_us": [[s, e] for s, e in gt_intervals_us],
                "fps": fps,
                "frame_count": len(frames),
            }
        )
    return records


def main() -> None:
    if not CLI_BIN.exists():
        raise RuntimeError(f"Build cryptolens-fixtures release binary first: missing {CLI_BIN}")

    foreign_dev = cv2.resize(_to_rgb_base(skdata.colorwheel()), (160, 120), interpolation=cv2.INTER_AREA)
    foreign_conf = cv2.resize(_to_rgb_base(skdata.page()), (160, 120), interpolation=cv2.INTER_AREA)

    dev_variants = [
        "clean_unsigned",
        "clean_signed_c2pa",
        "benign_exposure_fade",
        "attack_segment_splice",
        "attack_frame_duplication",
        "attack_frame_spatial_splice",
        "attack_c2pa_signed_broken_mdat",
        "attack_c2pa_signed_plus_splice",
    ]
    conf_variants = [
        "clean_unsigned",
        "clean_signed_c2pa",
        "benign_crf28_recompress",
        "benign_exposure_fade",
        "benign_static_hold",
        "attack_segment_splice",
        "attack_frame_insertion_flash",
        "attack_frame_duplication",
        "attack_frame_spatial_splice",
        "attack_temporal_reorder",
        "attack_c2pa_signed_broken_mdat",
        "attack_c2pa_signed_plus_splice",
    ]

    all_records: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        _, chain_p, key_p = _create_ephemeral_ca_in_temp(Path(td))

        for idx, seed in enumerate(DEV_SEEDS, start=1):
            cluster = f"dev_proc_{idx:02d}"
            frames = _pan_sequence(_build_procedural_canvas(seed), n_frames=36)
            all_records.extend(
                _build_variants_for_source(
                    split="dev",
                    cluster_id=cluster,
                    license_note="Deterministic procedural synthetic motion sequence (CC0)",
                    base_frames=frames,
                    foreign_frame=foreign_dev,
                    variants_to_make=dev_variants,
                    chain_p=chain_p,
                    key_p=key_p,
                )
            )

        for name, lic in CONFIRMATORY_SOURCES:
            canvas = _to_rgb_base(getattr(skdata, name)())
            frames = _pan_sequence(canvas, n_frames=36)
            all_records.extend(
                _build_variants_for_source(
                    split="confirmatory",
                    cluster_id=f"src_{name}",
                    license_note=lic,
                    base_frames=frames,
                    foreign_frame=foreign_conf,
                    variants_to_make=conf_variants,
                    chain_p=chain_p,
                    key_p=key_p,
                )
            )

    dev_clusters = sorted({r["source_cluster"] for r in all_records if r["split"] == "dev"})
    conf_clusters = sorted({r["source_cluster"] for r in all_records if r["split"] == "confirmatory"})
    assert set(dev_clusters).isdisjoint(set(conf_clusters))

    manifest = {
        "schema_version": "cryptolens.video_corpus_manifest.v1",
        "mission": "Mission 09: CHRONOS",
        "source_disjointness_verified": True,
        "dev_clusters": dev_clusters,
        "confirmatory_clusters": conf_clusters,
        "counts": {
            "total": len(all_records),
            "dev": sum(1 for r in all_records if r["split"] == "dev"),
            "confirmatory": sum(1 for r in all_records if r["split"] == "confirmatory"),
        },
        "items": all_records,
    }
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(manifest["counts"], indent=2))


if __name__ == "__main__":
    main()
