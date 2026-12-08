import hashlib
import struct
import pytest
from hypothesis import given, strategies as st

LEAF_TAG = b"CRYPTOLENS:LEAF:v0:"
NODE_TAG = b"CRYPTOLENS:NODE:v0:"


def leaf_hash(image_id: bytes, width: int, height: int, row: int, col: int, tile_bytes: bytes) -> bytes:
    header = struct.pack(">IIII", width, height, row, col)
    return hashlib.sha256(LEAF_TAG + struct.pack(">I", len(image_id)) + image_id + header + tile_bytes).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_TAG + left + right).digest()


def build_merkle_tree(image_id: bytes, width: int, height: int, tiles: dict[tuple[int, int], bytes]):
    coords = sorted(tiles.keys())
    leaves = {c: leaf_hash(image_id, width, height, c[0], c[1], tiles[c]) for c in coords}
    level = [leaves[c] for c in coords]
    if not level:
        return hashlib.sha256(NODE_TAG).digest(), leaves
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            l = level[i]
            r = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(node_hash(l, r))
        level = nxt
    return level[0], leaves


def verify_spatial(reference_mode: str, signed_root: bytes, image_id: bytes, width: int, height: int,
                   tiles: dict[tuple[int, int], bytes], signed_leaves: dict[tuple[int, int], bytes] | None = None):
    computed_root, computed_leaves = build_merkle_tree(image_id, width, height, tiles)
    root_ok = (computed_root == signed_root)
    if reference_mode == "ROOT_ONLY":
        return {
            "root_valid": root_ok,
            "localized_modified_tiles": None,
            "unlocalizable_reason": None if root_ok else "ROOT_ONLY mode lacks authenticated leaf hashes or inclusion proofs",
        }
    if reference_mode == "FULL_LEAVES" and signed_leaves is not None:
        modified = [c for c, h in computed_leaves.items() if signed_leaves.get(c) != h]
        return {"root_valid": root_ok, "localized_modified_tiles": modified, "unlocalizable_reason": None}
    raise ValueError("Unsupported reference_mode")


def test_single_bit_tamper_localized_with_full_leaves():
    tiles = {(0, 0): b"\x10" * 16, (0, 1): b"\x20" * 16, (1, 0): b"\x30" * 16, (1, 1): b"\x40" * 16}
    root, leaves = build_merkle_tree(b"img-001", 32, 32, tiles)
    tampered = dict(tiles)
    tampered[(1, 0)] = bytes([tiles[(1, 0)][0] ^ 0x01]) + tiles[(1, 0)][1:]
    res = verify_spatial("FULL_LEAVES", root, b"img-001", 32, 32, tampered, leaves)
    assert res["root_valid"] is False
    assert res["localized_modified_tiles"] == [(1, 0)]


def test_root_only_cannot_localize():
    tiles = {(0, 0): b"AAAA", (0, 1): b"BBBB"}
    root, _ = build_merkle_tree(b"img-002", 16, 8, tiles)
    tampered = {(0, 0): b"AAAA", (0, 1): b"BBBC"}
    res = verify_spatial("ROOT_ONLY", root, b"img-002", 16, 8, tampered)
    assert res["root_valid"] is False
    assert res["localized_modified_tiles"] is None
    assert "ROOT_ONLY" in res["unlocalizable_reason"]


def test_tile_permutation_and_cross_image_collage_rejected():
    tiles = {(0, 0): b"TILE_A", (0, 1): b"TILE_B"}
    root_a, leaves_a = build_merkle_tree(b"img-A", 16, 8, tiles)
    swapped = {(0, 0): b"TILE_B", (0, 1): b"TILE_A"}
    assert verify_spatial("FULL_LEAVES", root_a, b"img-A", 16, 8, swapped, leaves_a)["root_valid"] is False
    # Cross-image reuse of exact same tile bytes at exact same coordinate
    root_b, _ = build_merkle_tree(b"img-B", 16, 8, tiles)
    assert root_a != root_b


@given(st.binary(min_size=1, max_size=64), st.binary(min_size=1, max_size=64))
def test_domain_separation_leaf_vs_node(a, b):
    assert LEAF_TAG != NODE_TAG
    assert leaf_hash(b"id", 8, 8, 0, 0, a + b) != node_hash(
        hashlib.sha256(a).digest(), hashlib.sha256(b).digest()
    )
