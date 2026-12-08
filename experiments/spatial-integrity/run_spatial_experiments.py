"""M01-T08: Expanded spatial Merkle integrity feasibility & transformation sensitivity."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import time
import tracemalloc
from pathlib import Path
import numpy as np
from PIL import Image

OUT_DIR = Path(__file__).resolve().parent
LEAF_TAG = b"CRYPTOLENS:LEAF:v1:"
NODE_TAG = b"CRYPTOLENS:NODE:v1:"


def canonical_tiles(arr: np.ndarray, tile_size: int) -> tuple[int, int, dict[tuple[int, int], bytes]]:
    h, w, _ = arr.shape
    tiles: dict[tuple[int, int], bytes] = {}
    rows = (h + tile_size - 1) // tile_size
    cols = (w + tile_size - 1) // tile_size
    for r in range(rows):
        for c in range(cols):
            y0, y1 = r * tile_size, min(h, (r + 1) * tile_size)
            x0, x1 = c * tile_size, min(w, (c + 1) * tile_size)
            patch = np.ascontiguousarray(arr[y0:y1, x0:x1, :])
            tiles[(r, c)] = patch.tobytes()
    return w, h, tiles


def leaf_hash(image_id: bytes, w: int, h: int, r: int, c: int, tile_bytes: bytes) -> bytes:
    meta = struct.pack(">IIII", w, h, r, c)
    return hashlib.sha256(LEAF_TAG + struct.pack(">I", len(image_id)) + image_id + meta + tile_bytes).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_TAG + left + right).digest()


def build_merkle(image_id: bytes, arr: np.ndarray, tile_size: int):
    w, h, tiles = canonical_tiles(arr, tile_size)
    coords = sorted(tiles.keys())
    leaves = [leaf_hash(image_id, w, h, r, c, tiles[(r, c)]) for r, c in coords]
    levels = [leaves]
    cur = leaves
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            l = cur[i]
            r_node = cur[i + 1] if i + 1 < len(cur) else cur[i]
            nxt.append(node_hash(l, r_node))
        levels.append(nxt)
        cur = nxt
    return {"root": cur[0], "coords": coords, "leaves": dict(zip(coords, leaves)), "levels": levels, "w": w, "h": h}


def inclusion_proof(tree: dict, idx: int) -> list[tuple[str, bytes]]:
    proof = []
    cur_idx = idx
    for lvl in tree["levels"][:-1]:
        if cur_idx % 2 == 0:
            sib_idx = cur_idx + 1 if cur_idx + 1 < len(lvl) else cur_idx
            proof.append(("R", lvl[sib_idx]))
        else:
            proof.append(("L", lvl[cur_idx - 1]))
        cur_idx //= 2
    return proof


def verify_proof(leaf_digest: bytes, proof: list[tuple[str, bytes]], expected_root: bytes) -> bool:
    cur = leaf_digest
    for side, sib in proof:
        cur = node_hash(cur, sib) if side == "R" else node_hash(sib, cur)
    return cur == expected_root


def verify_against_ref(image_id: bytes, candidate: np.ndarray, tile_size: int, ref_tree: dict, mode: str) -> dict:
    h, w, _ = candidate.shape
    if (w, h) != (ref_tree["w"], ref_tree["h"]):
        return {"root_valid": False, "reason": f"DIMENSION_MISMATCH({w}x{h}!={ref_tree['w']}x{ref_tree['h']})", "modified_tiles": None}
    cand_tree = build_merkle(image_id, candidate, tile_size)
    root_ok = (cand_tree["root"] == ref_tree["root"])
    if mode == "ROOT_ONLY":
        return {
            "root_valid": root_ok,
            "reason": None if root_ok else "ROOT_ONLY_UNLOCALIZABLE",
            "modified_tiles": None,
        }
    modified = [c for c in ref_tree["coords"] if cand_tree["leaves"][c] != ref_tree["leaves"][c]]
    return {"root_valid": root_ok, "modified_tiles": modified, "modified_count": len(modified), "total_tiles": len(ref_tree["coords"])}


def main():
    rng = np.random.default_rng(2026)
    base = rng.integers(0, 256, size=(256, 256, 3), dtype=np.uint8)
    img_id = b"cryptolens-spatial-ref-256"

    # Controlled transforms
    local_edit = base.copy()
    local_edit[40:56, 40:56, :] ^= 0x3F  # 16x16 localized edit at (40..56, 40..56)

    cropped = base[:224, :224, :].copy()
    resized = np.array(Image.fromarray(base).resize((192, 192), Image.Resampling.BILINEAR))
    rotated = np.rot90(base, k=1).copy()
    buf = io.BytesIO()
    Image.fromarray(base).save(buf, format="JPEG", quality=95)
    jpeg95 = np.array(Image.open(io.BytesIO(buf.getvalue())))

    tile_benchmarks = []
    transform_matrix = []
    for ts in [16, 32, 64, 128]:
        tracemalloc.start()
        t0 = time.perf_counter()
        ref = build_merkle(img_id, base, ts)
        build_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        t1 = time.perf_counter()
        res_clean = verify_against_ref(img_id, base, ts, ref, "FULL_LEAVES")
        verify_ms = (time.perf_counter() - t1) * 1000.0

        proof0 = inclusion_proof(ref, 0)
        proof_ok = verify_proof(ref["leaves"][ref["coords"][0]], proof0, ref["root"])
        num_tiles = len(ref["coords"])

        tile_benchmarks.append({
            "tile_size_px": ts,
            "tile_count": num_tiles,
            "full_leaves_bytes": num_tiles * 32,
            "single_inclusion_proof_bytes": len(proof0) * 33,
            "merkle_depth": len(proof0),
            "build_ms": round(build_ms, 3),
            "verify_ms": round(verify_ms, 3),
            "peak_mem_kib": round(peak_bytes / 1024.0, 2),
            "proof_roundtrip_ok": proof_ok,
            "clean_ok": res_clean["root_valid"],
        })

        for tname, cand, mode in [
            ("local_edit_16x16_full_leaves", local_edit, "FULL_LEAVES"),
            ("local_edit_16x16_root_only", local_edit, "ROOT_ONLY"),
            ("jpeg_q95_recompress", jpeg95, "FULL_LEAVES"),
            ("crop_224x224", cropped, "FULL_LEAVES"),
            ("resize_192x192", resized, "FULL_LEAVES"),
            ("rot90", rotated, "FULL_LEAVES"),
        ]:
            out = verify_against_ref(img_id, cand, ts, ref, mode)
            transform_matrix.append({"tile_size_px": ts, "transform": tname, "mode": mode, **out})

    payload = {"tile_benchmarks": tile_benchmarks, "transform_matrix": transform_matrix}
    (OUT_DIR / "spatial_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for b in tile_benchmarks:
        print(f"ts={b['tile_size_px']:3d} | tiles={b['tile_count']:3d} | leaves={b['full_leaves_bytes']:5d}B | proof={b['single_inclusion_proof_bytes']:3d}B | verify={b['verify_ms']:.2f}ms")
    for m in transform_matrix:
        if m["tile_size_px"] == 64:
            print(f"ts=64 | {m['transform']} | root_valid={m['root_valid']} | modified={m.get('modified_count')} | reason={m.get('reason')}")


if __name__ == "__main__":
    main()
