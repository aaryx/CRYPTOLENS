"""Python reference implementation for CRYPTOLENS Spatial Integrity (`cryptolens.spatial.merkle.v1`).

Mirrors crates/cryptolens-spatial byte-for-byte for PNG canonicalization, RFC 9162 §2.1 odd-tree
splitting, binary domain separation, proof verification, and localization mapping.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import re
import struct
from typing import Any

from PIL import Image, ImageOps

SPATIAL_PROTOCOL_VERSION = "cryptolens.spatial.merkle.v1"
PROFILE_PNG_LOSSLESS_V1 = "rgba8-exif-baked-lossless-v1"
PROFILE_JPEG_ZUNE_V1 = "rgba8-exif-baked-zune-jpeg-v1"
LEAF_DOMAIN_TAG = b"CRYPTOLENS-SPATIAL-LEAF-V1"
NODE_DOMAIN_TAG = b"CRYPTOLENS-SPATIAL-NODE-V1"
MAX_AUDIT_PATH_LEN = 32
MAX_SPATIAL_TILES = 65_536
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True)
class CanonicalBounds:
    max_file_bytes: int = 64 * 1024 * 1024
    min_dimension_px: int = 16
    max_total_pixels: int = 24_000_000
    max_decoded_bytes: int = 96 * 1024 * 1024
    max_tile_count: int = MAX_SPATIAL_TILES


@dataclass(frozen=True)
class CanonicalImage:
    profile_id: str
    width: int
    height: int
    pixel_format: str
    pixels: bytes
    icc_present: bool
    exif_orientation_baked: int
    input_sha256: str


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_sha256_prefixed(val: str) -> bytes | None:
    if not isinstance(val, str) or not _SHA256_RE.match(val):
        return None
    return bytes.fromhex(val[7:])


def _inspect_png_predecode(raw: bytes, bounds: CanonicalBounds) -> tuple[int, int]:
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Invalid PNG header")
    off = 8
    dims: tuple[int, int] | None = None
    saw_iend = False
    while off < len(raw):
        if off + 8 > len(raw):
            raise ValueError("Truncated PNG chunk header")
        clen = struct.unpack(">I", raw[off : off + 4])[0]
        ctype = raw[off + 4 : off + 8]
        if ctype != b"IDAT" and clen > 16 * 1024 * 1024:
            raise ValueError("PNG metadata chunk exceeds 16 MiB cap")
        next_off = off + 12 + clen
        if next_off > len(raw):
            raise ValueError("Truncated PNG chunk payload")
        body = raw[off + 8 : off + 8 + clen]
        if ctype == b"IHDR":
            if len(body) < 13 or dims is not None:
                raise ValueError("Invalid or duplicate PNG IHDR")
            w, h = struct.unpack(">II", body[:8])
            if w == 0 or h == 0:
                raise ValueError("Zero PNG dimension")
            if min(w, h) < bounds.min_dimension_px:
                raise ValueError(f"PNG {w}x{h} below min_dimension_px={bounds.min_dimension_px}")
            if w * h > bounds.max_total_pixels or w * h * 4 > bounds.max_decoded_bytes:
                raise ValueError(f"PNG {w}x{h} exceeds pre-decode pixel bomb ceiling")
            dims = (w, h)
        elif ctype == b"acTL":
            raise ValueError("Animated PNG (APNG acTL) is unsupported")
        elif ctype == b"IEND":
            saw_iend = True
            break
        off = next_off
    if not saw_iend or dims is None:
        raise ValueError("PNG missing IHDR or IEND")
    return dims


def canonicalize_image_bytes(
    raw: bytes,
    expected_ext: str | None = None,
    bounds: CanonicalBounds | None = None,
) -> CanonicalImage:
    b = bounds or CanonicalBounds()
    if not raw or len(raw) > b.max_file_bytes:
        raise ValueError(f"File length {len(raw)} outside bounds 1..={b.max_file_bytes}")
    is_png = len(raw) >= 8 and raw[:8] == b"\x89PNG\r\n\x1a\n"
    is_jpeg = len(raw) >= 3 and raw[:3] == b"\xff\xd8\xff"
    if not is_png and not is_jpeg:
        raise ValueError("Only single-frame PNG and JPEG are supported")
    if expected_ext is not None:
        ext = expected_ext.strip().lstrip(".").lower()
        if ext not in ("png", "jpg", "jpeg"):
            raise ValueError(f"Unsupported extension .{ext}")
        if (is_png and ext != "png") or (is_jpeg and ext == "png"):
            raise ValueError(f"Extension .{ext} mismatches container magic")

    if is_png:
        _inspect_png_predecode(raw, b)
        profile_id = PROFILE_PNG_LOSSLESS_V1
    else:
        profile_id = PROFILE_JPEG_ZUNE_V1

    with Image.open(io.BytesIO(raw)) as im:
        w, h = im.size
        if min(w, h) < b.min_dimension_px or w * h > b.max_total_pixels or w * h * 4 > b.max_decoded_bytes:
            raise ValueError("Image exceeds pixel bounds")
        exif = im.getexif()
        orientation = int(exif.get(0x0112, 1)) if exif else 1
        if not (1 <= orientation <= 8):
            orientation = 1
        icc_present = "icc_profile" in im.info
        oriented = ImageOps.exif_transpose(im)
        rgba = oriented.convert("RGBA")
        fw, fh = rgba.size
        if min(fw, fh) < b.min_dimension_px or fw * fh > b.max_total_pixels:
            raise ValueError("Oriented image violates pixel bounds")
        pixels = rgba.tobytes("raw", "RGBA")

    return CanonicalImage(
        profile_id=profile_id,
        width=fw,
        height=fh,
        pixel_format="RGBA8",
        pixels=pixels,
        icc_present=icc_present,
        exif_orientation_baked=orientation,
        input_sha256=sha256_prefixed(raw),
    )


def _write_len_str(s: str) -> bytes:
    enc = s.encode("utf-8")
    return struct.pack(">H", len(enc)) + enc


def largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def hash_internal_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + NODE_DOMAIN_TAG + left + right).digest()


def _mth_slice(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = largest_power_of_two_less_than(n)
    return hash_internal_node(_mth_slice(leaves[:k]), _mth_slice(leaves[k:]))


def compute_merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("Merkle tree requires at least 1 leaf")
    return _mth_slice(leaves)


def _collect_audit_path(leaves: list[bytes], leaf_idx: int, out: list[tuple[str, bytes]]) -> None:
    n = len(leaves)
    if n <= 1:
        return
    k = largest_power_of_two_less_than(n)
    if leaf_idx < k:
        _collect_audit_path(leaves[:k], leaf_idx, out)
        out.append(("R", _mth_slice(leaves[k:])))
    else:
        _collect_audit_path(leaves[k:], leaf_idx - k, out)
        out.append(("L", _mth_slice(leaves[:k])))


def _expected_sides(idx: int, n: int, out: list[str]) -> None:
    if n <= 1:
        return
    k = largest_power_of_two_less_than(n)
    if idx < k:
        _expected_sides(idx, k, out)
        out.append("R")
    else:
        _expected_sides(idx - k, n - k, out)
        out.append("L")


def verify_audit_path(
    leaf_hash: bytes,
    leaf_idx: int,
    tree_size: int,
    audit_path: list[dict[str, Any]],
    expected_root: bytes,
) -> bool:
    if tree_size == 0 or leaf_idx >= tree_size or len(audit_path) > MAX_AUDIT_PATH_LEN:
        return False
    expected_sides: list[str] = []
    _expected_sides(leaf_idx, tree_size, expected_sides)
    if len(audit_path) != len(expected_sides):
        return False
    cur = leaf_hash
    for step, exp_side in zip(audit_path, expected_sides):
        if step.get("side") != exp_side:
            return False
        sib = parse_sha256_prefixed(step.get("sibling_hash", ""))
        if sib is None:
            return False
        cur = hash_internal_node(cur, sib) if exp_side == "R" else hash_internal_node(sib, cur)
    return cur == expected_root


def compute_tile_leaves(
    canonical: CanonicalImage,
    reference_id: str,
    tile_w: int,
    tile_h: int,
) -> tuple[int, int, list[bytes]]:
    if not _SHA256_RE.match(reference_id):
        raise ValueError(f"Invalid reference_id: {reference_id}")
    if tile_w <= 0 or tile_h <= 0 or canonical.width <= 0 or canonical.height <= 0:
        raise ValueError("Tile and image dimensions must be positive")
    bpp = 4 if canonical.pixel_format == "RGBA8" else 3
    if len(canonical.pixels) != canonical.width * canonical.height * bpp:
        raise ValueError("Pixel buffer length mismatch")

    cols = (canonical.width + tile_w - 1) // tile_w
    rows = (canonical.height + tile_h - 1) // tile_h
    tree_size = rows * cols
    if tree_size <= 0 or tree_size > MAX_SPATIAL_TILES:
        raise ValueError(f"Tile count {tree_size} out of bounds")

    pix_code = 1 if canonical.pixel_format == "RGBA8" else 2
    stride = canonical.width * bpp
    static_prefix = (
        b"\x00"
        + LEAF_DOMAIN_TAG
        + _write_len_str(SPATIAL_PROTOCOL_VERSION)
        + _write_len_str(canonical.profile_id)
        + _write_len_str("sha256")
        + _write_len_str(reference_id)
        + struct.pack(">IIBII", canonical.width, canonical.height, pix_code, tile_w, tile_h)
    )
    leaves: list[bytes] = []
    for r in range(rows):
        y0 = r * tile_h
        actual_h = min(tile_h, canonical.height - y0)
        for c in range(cols):
            x0 = c * tile_w
            actual_w = min(tile_w, canonical.width - x0)
            row_bytes = actual_w * bpp
            chunks = [
                canonical.pixels[(y0 + dy) * stride + x0 * bpp : (y0 + dy) * stride + x0 * bpp + row_bytes]
                for dy in range(actual_h)
            ]
            tile_payload = b"".join(chunks)
            preimage = (
                static_prefix
                + struct.pack(">IIIIQI", r, c, actual_w, actual_h, tree_size, len(tile_payload))
                + tile_payload
            )
            leaves.append(hashlib.sha256(preimage).digest())
    return rows, cols, leaves


def build_commitment(
    canonical: CanonicalImage,
    reference_id: str,
    tile_w: int,
    tile_h: int,
) -> tuple[dict[str, Any], list[str]]:
    rows, cols, raw_leaves = compute_tile_leaves(canonical, reference_id, tile_w, tile_h)
    root = compute_merkle_root(raw_leaves)
    comm = {
        "schema_version": "cryptolens.spatial_commitment.v1",
        "protocol_version": SPATIAL_PROTOCOL_VERSION,
        "canonical_profile_id": canonical.profile_id,
        "hash_alg": "sha256",
        "reference_id": reference_id,
        "width": canonical.width,
        "height": canonical.height,
        "pixel_format": canonical.pixel_format,
        "tile_w": tile_w,
        "tile_h": tile_h,
        "rows": rows,
        "cols": cols,
        "tree_size": len(raw_leaves),
        "merkle_root": "sha256:" + root.hex(),
        "icc_present": canonical.icc_present,
        "exif_orientation_baked": canonical.exif_orientation_baked,
    }
    return comm, ["sha256:" + h.hex() for h in raw_leaves]


def generate_selective_proofs(
    canonical: CanonicalImage,
    reference_id: str,
    tile_w: int,
    tile_h: int,
    coords: list[tuple[int, int]],
) -> dict[str, Any]:
    rows, cols, raw_leaves = compute_tile_leaves(canonical, reference_id, tile_w, tile_h)
    root = compute_merkle_root(raw_leaves)
    comm, _ = build_commitment(canonical, reference_id, tile_w, tile_h)
    comm["merkle_root"] = "sha256:" + root.hex()
    seen: set[tuple[int, int]] = set()
    proofs = []
    for r, c in coords:
        if r < 0 or c < 0 or r >= rows or c >= cols:
            raise ValueError(f"Coordinate ({r},{c}) out of bounds")
        if (r, c) in seen:
            raise ValueError(f"Duplicate coordinate ({r},{c})")
        seen.add((r, c))
        idx = r * cols + c
        raw_path: list[tuple[str, bytes]] = []
        _collect_audit_path(raw_leaves, idx, raw_path)
        proofs.append({
            "row": r,
            "col": c,
            "reference_leaf_hash": "sha256:" + raw_leaves[idx].hex(),
            "audit_path": [
                {"side": s, "sibling_hash": "sha256:" + h.hex()} for s, h in raw_path
            ],
        })
    return {
        "schema_version": "cryptolens.spatial_proof.v1",
        "commitment": comm,
        "proof_mode": "SELECTIVE_AUTHENTICATED_PROOFS",
        "selective_proofs": proofs,
    }


def verify_spatial_proof(candidate: CanonicalImage, bundle: dict[str, Any]) -> dict[str, Any]:
    if bundle.get("schema_version") != "cryptolens.spatial_proof.v1":
        raise ValueError("Invalid spatial proof schema_version")
    comm = bundle["commitment"]
    if (
        comm.get("schema_version") != "cryptolens.spatial_commitment.v1"
        or comm.get("protocol_version") != SPATIAL_PROTOCOL_VERSION
        or comm.get("hash_alg") != "sha256"
    ):
        raise ValueError("Unsupported commitment version or hash algorithm")
    trusted_root = parse_sha256_prefixed(comm["merkle_root"])
    if trusted_root is None:
        raise ValueError("Malformed merkle_root")

    w, h = comm["width"], comm["height"]
    tw, th = comm["tile_w"], comm["tile_h"]
    rows, cols = comm["rows"], comm["cols"]
    total_tiles = comm["tree_size"]
    if tw <= 0 or th <= 0 or w <= 0 or h <= 0 or cols != (w + tw - 1) // tw or rows != (h + th - 1) // th or total_tiles != rows * cols:
        raise ValueError("Inconsistent commitment dimensions")

    mode = bundle["proof_mode"]
    if (candidate.width, candidate.height, candidate.pixel_format, candidate.profile_id) != (
        w, h, comm["pixel_format"], comm["canonical_profile_id"]
    ):
        return {
            "width": candidate.width,
            "height": candidate.height,
            "reference_width": w,
            "reference_height": h,
            "tile_w": tw,
            "tile_h": th,
            "rows": rows,
            "cols": cols,
            "total_tiles": total_tiles,
            "proof_mode": mode,
            "root_only_broken_unlocalizable": False,
            "geometry_compatible": False,
            "authenticated_tile_count": 0,
            "matching_tile_count": 0,
            "mismatching_tile_count": 0,
            "invalid_proof_count": 0,
            "unknown_tile_count": total_tiles,
            "spatial_coverage": 0.0,
            "tile_states": {},
            "mismatched_coords": [],
        }

    _, _, cand_leaves = compute_tile_leaves(candidate, comm["reference_id"], tw, th)
    cand_root = compute_merkle_root(cand_leaves)

    if mode == "ROOT_ONLY":
        intact = cand_root == trusted_root
        states = {
            f"{r},{c}": ("VERIFIED_UNCHANGED" if intact else "UNKNOWN_REGION")
            for r in range(rows)
            for c in range(cols)
        }
        return {
            "width": candidate.width,
            "height": candidate.height,
            "reference_width": w,
            "reference_height": h,
            "tile_w": tw,
            "tile_h": th,
            "rows": rows,
            "cols": cols,
            "total_tiles": total_tiles,
            "proof_mode": mode,
            "root_only_broken_unlocalizable": not intact,
            "geometry_compatible": True,
            "authenticated_tile_count": total_tiles if intact else 0,
            "matching_tile_count": total_tiles if intact else 0,
            "mismatching_tile_count": 0,
            "invalid_proof_count": 0,
            "unknown_tile_count": 0 if intact else total_tiles,
            "spatial_coverage": 1.0 if intact else 0.0,
            "tile_states": states,
            "mismatched_coords": [],
        }

    if mode == "FULL_AUTHENTICATED_LEAVES":
        leaf_strs = bundle.get("leaf_hashes")
        if not isinstance(leaf_strs, list) or len(leaf_strs) != total_tiles:
            raise ValueError("Invalid leaf_hashes length")
        ref_leaves = []
        for s in leaf_strs:
            b = parse_sha256_prefixed(s)
            if b is None:
                raise ValueError("Malformed leaf hash")
            ref_leaves.append(b)
        if compute_merkle_root(ref_leaves) != trusted_root:
            return {
                "width": candidate.width,
                "height": candidate.height,
                "reference_width": w,
                "reference_height": h,
                "tile_w": tw,
                "tile_h": th,
                "rows": rows,
                "cols": cols,
                "total_tiles": total_tiles,
                "proof_mode": mode,
                "root_only_broken_unlocalizable": False,
                "geometry_compatible": True,
                "authenticated_tile_count": 0,
                "matching_tile_count": 0,
                "mismatching_tile_count": 0,
                "invalid_proof_count": total_tiles,
                "unknown_tile_count": 0,
                "spatial_coverage": 0.0,
                "tile_states": {f"{r},{c}": "INVALID_PROOF" for r in range(rows) for c in range(cols)},
                "mismatched_coords": [],
            }
        states: dict[str, str] = {}
        mismatched = []
        match_cnt = 0
        for r in range(rows):
            for c in range(cols):
                idx = r * cols + c
                if cand_leaves[idx] == ref_leaves[idx]:
                    states[f"{r},{c}"] = "VERIFIED_UNCHANGED"
                    match_cnt += 1
                else:
                    states[f"{r},{c}"] = "VERIFIED_REFERENCE_MISMATCH"
                    mismatched.append([r, c])
        return {
            "width": candidate.width,
            "height": candidate.height,
            "reference_width": w,
            "reference_height": h,
            "tile_w": tw,
            "tile_h": th,
            "rows": rows,
            "cols": cols,
            "total_tiles": total_tiles,
            "proof_mode": mode,
            "root_only_broken_unlocalizable": False,
            "geometry_compatible": True,
            "authenticated_tile_count": total_tiles,
            "matching_tile_count": match_cnt,
            "mismatching_tile_count": len(mismatched),
            "invalid_proof_count": 0,
            "unknown_tile_count": 0,
            "spatial_coverage": 1.0,
            "tile_states": states,
            "mismatched_coords": mismatched,
        }

    if mode == "SELECTIVE_AUTHENTICATED_PROOFS":
        entries = bundle.get("selective_proofs")
        if not isinstance(entries, list) or len(entries) > MAX_SPATIAL_TILES:
            raise ValueError("Invalid selective_proofs list")
        states = {f"{r},{c}": "UNKNOWN_REGION" for r in range(rows) for c in range(cols)}
        seen_c: set[tuple[int, int]] = set()
        mismatched = []
        auth_cnt = 0
        match_cnt = 0
        invalid_cnt = 0
        for item in entries:
            r, c = item["row"], item["col"]
            if r < 0 or c < 0 or r >= rows or c >= cols:
                raise ValueError("Coordinate out of bounds")
            if (r, c) in seen_c:
                raise ValueError("Duplicate selective proof coordinate")
            seen_c.add((r, c))
            if len(item["audit_path"]) > MAX_AUDIT_PATH_LEN:
                raise ValueError("audit_path length exceeded")
            idx = r * cols + c
            ref_leaf = parse_sha256_prefixed(item["reference_leaf_hash"])
            ok = ref_leaf is not None and verify_audit_path(
                ref_leaf, idx, total_tiles, item["audit_path"], trusted_root
            )
            if not ok:
                states[f"{r},{c}"] = "INVALID_PROOF"
                invalid_cnt += 1
            else:
                auth_cnt += 1
                if cand_leaves[idx] == ref_leaf:
                    states[f"{r},{c}"] = "VERIFIED_UNCHANGED"
                    match_cnt += 1
                else:
                    states[f"{r},{c}"] = "VERIFIED_REFERENCE_MISMATCH"
                    mismatched.append([r, c])
        unk_cnt = total_tiles - auth_cnt - invalid_cnt
        return {
            "width": candidate.width,
            "height": candidate.height,
            "reference_width": w,
            "reference_height": h,
            "tile_w": tw,
            "tile_h": th,
            "rows": rows,
            "cols": cols,
            "total_tiles": total_tiles,
            "proof_mode": mode,
            "root_only_broken_unlocalizable": False,
            "geometry_compatible": True,
            "authenticated_tile_count": auth_cnt,
            "matching_tile_count": match_cnt,
            "mismatching_tile_count": len(mismatched),
            "invalid_proof_count": invalid_cnt,
            "unknown_tile_count": unk_cnt,
            "spatial_coverage": auth_cnt / total_tiles,
            "tile_states": states,
            "mismatched_coords": mismatched,
        }

    raise ValueError(f"Unsupported proof_mode: {mode}")
