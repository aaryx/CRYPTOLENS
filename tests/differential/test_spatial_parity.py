"""M03-T14: Cross-language Native Rust, Python Reference, and Chromium WASM Spatial Parity Tests."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw
import pytest

from cryptolens_ref.spatial import (
    CanonicalBounds,
    build_commitment,
    canonicalize_image_bytes,
    generate_selective_proofs,
    sha256_prefixed,
    verify_spatial_proof,
)

ROOT = Path(__file__).resolve().parents[2]
_EXE_NAME = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
RUST_BIN = ROOT / "target" / "release" / _EXE_NAME
if not RUST_BIN.exists():
    RUST_BIN = ROOT / "target" / "debug" / _EXE_NAME
VEC_OUT = ROOT / "experiments/spatial-vectors/vectors.json"
JPEG_PARITY_OUT = ROOT / "experiments/spatial-vectors/jpeg_decoder_parity.json"
WASM_JSON = ROOT / "experiments/wasm-c2pa-probe/wasm_probe_results.json"


def _rust_cli(*args: str) -> dict:
    p = subprocess.run([str(RUST_BIN), *args], capture_output=True, text=True, check=True)
    return json.loads(p.stdout)


def _synth_png(path: Path, size: tuple[int, int], mode: str, seed: int) -> None:
    rng = np.random.default_rng(seed)
    if mode == "RGBA":
        arr = rng.integers(10, 240, size=(size[1], size[0], 4), dtype=np.uint8)
        arr[0, 0] = [12, 34, 56, 0]  # explicit transparent pixel with nonzero RGB
        im = Image.fromarray(arr, "RGBA")
    elif mode == "RGB":
        arr = rng.integers(10, 240, size=(size[1], size[0], 3), dtype=np.uint8)
        im = Image.fromarray(arr, "RGB")
    elif mode == "L":
        arr = rng.integers(10, 240, size=(size[1], size[0]), dtype=np.uint8)
        im = Image.fromarray(arr, "L")
    else:
        arr = rng.integers(10, 240, size=(size[1], size[0], 3), dtype=np.uint8)
        im = Image.fromarray(arr, "RGB").convert("P")
    im.save(path, format="PNG")


@pytest.mark.parametrize(
    "name,size,mode,tile_w,tile_h,seed",
    [
        ("rect_odd_rgba_65x37", (65, 37), "RGBA", 16, 16, 5101),
        ("single_tile_rgb_17x19", (17, 19), "RGB", 32, 32, 5102),
        ("grayscale_png_64x48", (64, 48), "L", 24, 16, 5103),
        ("palette_png_80x50", (80, 50), "P", 32, 32, 5104),
        ("grid_128x128_rgba", (128, 128), "RGBA", 32, 32, 5105),
    ],
)
def test_native_rust_and_python_png_merkle_parity_exact(tmp_path: Path, name: str, size, mode, tile_w, tile_h, seed):
    png_path = tmp_path / f"{name}.png"
    _synth_png(png_path, size, mode, seed)

    raw = png_path.read_bytes()
    canon = canonicalize_image_bytes(raw, "png", CanonicalBounds())
    ref_id = sha256_prefixed(canon.pixels)
    py_comm, py_leaves = build_commitment(canon, ref_id, tile_w, tile_h)

    rust_bundle = _rust_cli(
        "spatial-commit",
        "--input", str(png_path),
        "--tile-w", str(tile_w),
        "--tile-h", str(tile_h),
        "--mode", "full",
    )
    assert rust_bundle["commitment"] == py_comm
    assert rust_bundle["leaf_hashes"] == py_leaves

    # Selective proof parity on [0,0] and last tile
    last_r, last_c = py_comm["rows"] - 1, py_comm["cols"] - 1
    coords_arg = f"0,0;{last_r},{last_c}" if (last_r, last_c) != (0, 0) else "0,0"
    coords_list = [(0, 0), (last_r, last_c)] if (last_r, last_c) != (0, 0) else [(0, 0)]
    py_sel = generate_selective_proofs(canon, ref_id, tile_w, tile_h, coords_list)
    rust_sel = _rust_cli(
        "spatial-commit",
        "--input", str(png_path),
        "--tile-w", str(tile_w),
        "--tile-h", str(tile_h),
        "--mode", "selective",
        "--coords", coords_arg,
    )
    assert rust_sel == py_sel

    # Cross-verify Python-generated selective proof inside Rust CLI & vice versa
    sel_file = tmp_path / f"{name}_sel.json"
    sel_file.write_text(json.dumps(py_sel), encoding="utf-8")
    rust_ver = _rust_cli("spatial-verify", "--candidate", str(png_path), "--proof", str(sel_file))
    py_ver = verify_spatial_proof(canon, rust_sel)
    assert rust_ver["mismatched_coords"] == py_ver["mismatched_coords"] == []
    assert rust_ver["unknown_tile_count"] == py_ver["unknown_tile_count"]
    assert rust_ver["authenticated_tile_count"] == py_ver["authenticated_tile_count"]


def test_emit_deterministic_cross_language_vectors_and_check_jpeg_divergence():
    VEC_OUT.parent.mkdir(parents=True, exist_ok=True)
    sp_dir = ROOT / "experiments/spatial-adversarial/fixtures"
    vectors = {}
    for fname, tw, th in [
        ("sp01_intact.png", 32, 32),
        ("src_c_97x73.png", 32, 32),
    ]:
        p = sp_dir / fname
        canon = canonicalize_image_bytes(p.read_bytes(), "png", CanonicalBounds())
        ref_id = sha256_prefixed(canon.pixels)
        py_comm, py_leaves = build_commitment(canon, ref_id, tw, th)
        rust_bundle = _rust_cli("spatial-commit", "--input", str(p), "--tile-w", str(tw), "--tile-h", str(th), "--mode", "full")
        assert rust_bundle["commitment"] == py_comm
        vectors[fname] = {"commitment": py_comm, "first_leaf": py_leaves[0], "last_leaf": py_leaves[-1]}
    VEC_OUT.write_text(json.dumps({"schema_version": "1.0.0", "vectors": vectors}, indent=2), encoding="utf-8")

    # Explicit JPEG decoder comparison: Rust (zune-jpeg) vs Python (Pillow/libjpeg)
    jpeg_reports = {}
    for jname in ("sp16_jpg95.jpg", "sp17_jpg60.jpg"):
        jp = sp_dir / jname
        rust_jpg = _rust_cli("spatial-commit", "--input", str(jp), "--tile-w", "32", "--tile-h", "32", "--mode", "full")
        py_canon = canonicalize_image_bytes(jp.read_bytes(), "jpg", CanonicalBounds())
        py_comm, _ = build_commitment(py_canon, sha256_prefixed(py_canon.pixels), 32, 32)
        jpeg_reports[jname] = {
            "rust_zune_root": rust_jpg["commitment"]["merkle_root"],
            "python_pillow_root": py_comm["merkle_root"],
            "roots_match_across_jpeg_decoders": rust_jpg["commitment"]["merkle_root"] == py_comm["merkle_root"],
            "profile_bound": rust_jpg["commitment"]["canonical_profile_id"],
        }
    JPEG_PARITY_OUT.write_text(json.dumps({"schema_version": "1.0.0", "jpeg_decoders": jpeg_reports}, indent=2), encoding="utf-8")


def test_browser_wasm_spatial_and_jpeg_match_native_rust_exactly():
    assert WASM_JSON.exists(), f"Missing WASM probe results: {WASM_JSON}"
    wasm_data = json.loads(WASM_JSON.read_text(encoding="utf-8"))
    assert wasm_data["chrome_exit_code"] == 0
    assert wasm_data["probe_status"] == "DONE"
    sp = wasm_data["spatial_browser_results"]

    assert sp["spatial_png_intact"] == {"geometry_compatible": True, "mismatching_tile_count": 0, "mismatched_coords": []}
    assert sp["spatial_png_tampered"] == {"geometry_compatible": True, "mismatching_tile_count": 1, "mismatched_coords": [[0, 0]]}
    assert sp["spatial_png_rect_97x73"] == {"rows": 3, "cols": 4, "total_tiles": 12, "mismatching_tile_count": 0}

    # Exact Native Rust vs Browser WASM JPEG zune-jpeg root parity!
    jpg_path = ROOT / "experiments/spatial-adversarial/fixtures/sp16_jpg95.jpg"
    native_jpg = _rust_cli("spatial-commit", "--input", str(jpg_path), "--tile-w", "32", "--tile-h", "32", "--mode", "full")
    assert sp["spatial_jpeg_zune_commit"]["merkle_root"] == native_jpg["commitment"]["merkle_root"]
    assert sp["spatial_jpeg_zune_commit"]["profile_id"] == "rgba8-exif-baked-zune-jpeg-v1"
