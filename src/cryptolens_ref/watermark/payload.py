"""CRYPTOLENS Watermark Payload & Reference Identifier Codec (v1).

Implements explicit capacity accounting (`40/61/68/75` usable bits inside TrustMark's
100-bit latent codeword after BCH ECC & 4-bit version framing), strict protocol version and
non-zero namespace validation, and pure-Python BCH(t, 137) compatibility with Adobe TrustMark.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import secrets
from typing import Any

import numpy as np

from .bchecc import BCH

BCH_POLYNOMIAL = 137

# schema_id -> (name, ecc_t, data_bits, ecc_bits, version_bits_width, namespace_bits_width, locator_bits_width)
TRUSTMARK_SCHEMAS: dict[int, dict[str, Any]] = {
    0: {
        "name": "BCH_SUPER",
        "t": 8,
        "data_bits": 40,
        "ecc_bits": 56,
        "ver_bits": 4,
        "ns_bits": 4,
        "loc_bits": 32,
    },
    1: {
        "name": "BCH_5",
        "t": 5,
        "data_bits": 61,
        "ecc_bits": 35,
        "ver_bits": 4,
        "ns_bits": 9,
        "loc_bits": 48,
    },
    2: {
        "name": "BCH_4",
        "t": 4,
        "data_bits": 68,
        "ecc_bits": 28,
        "ver_bits": 4,
        "ns_bits": 16,
        "loc_bits": 48,
    },
    3: {
        "name": "BCH_3",
        "t": 3,
        "data_bits": 75,
        "ecc_bits": 21,
        "ver_bits": 4,
        "ns_bits": 11,
        "loc_bits": 60,
    },
}

_BCH_CACHE: dict[int, BCH] = {}


def _get_bch(t: int) -> BCH:
    if t not in _BCH_CACHE:
        _BCH_CACHE[t] = BCH(t, BCH_POLYNOMIAL)
    return _BCH_CACHE[t]


@dataclass(frozen=True)
class WatermarkPayloadV1:
    protocol_version: int
    namespace_id: int
    locator_hex: str
    trustmark_ecc_schema_id: int
    bit_length: int
    raw_bitstring: str

    @property
    def c2pa_soft_binding_value(self) -> str:
        return f"{self.trustmark_ecc_schema_id}*{self.raw_bitstring}"

    def to_bch_packet(self) -> np.ndarray:
        return encode_bitstream_trustmark(self.raw_bitstring, self.trustmark_ecc_schema_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "cryptolens.watermark_payload.v1",
            "protocol_version": self.protocol_version,
            "namespace_id": self.namespace_id,
            "locator_hex": self.locator_hex,
            "trustmark_ecc_schema_id": self.trustmark_ecc_schema_id,
            "bit_length": self.bit_length,
            "raw_bitstring": self.raw_bitstring,
            "c2pa_soft_binding_value": self.c2pa_soft_binding_value,
        }


def encode_locator_payload(
    protocol_version: int,
    namespace_id: int,
    locator_hex: str,
    ecc_schema_id: int = 1,
) -> WatermarkPayloadV1:
    if protocol_version != 1:
        raise ValueError(f"Unsupported watermark protocol_version: {protocol_version}")
    if ecc_schema_id not in TRUSTMARK_SCHEMAS:
        raise ValueError(f"Unsupported TrustMark ECC schema id: {ecc_schema_id}")
    spec = TRUSTMARK_SCHEMAS[ecc_schema_id]

    max_ns = (1 << spec["ns_bits"]) - 1
    if not isinstance(namespace_id, int) or isinstance(namespace_id, bool) or namespace_id < 1 or namespace_id > max_ns:
        raise ValueError(f"namespace_id must be in 1..={max_ns} for {spec['name']} (0 is reserved)")

    expected_hex_len = spec["loc_bits"] // 4
    if not isinstance(locator_hex, str) or len(locator_hex) != expected_hex_len:
        raise ValueError(f"locator_hex must be {expected_hex_len} hex chars for {spec['name']}")
    try:
        loc_int = int(locator_hex, 16)
    except ValueError as exc:
        raise ValueError(f"Invalid hex locator: {locator_hex!r}") from exc
    norm_hex = f"{loc_int:0{expected_hex_len}x}"

    raw_bitstring = (
        f"{protocol_version:0{spec['ver_bits']}b}"
        f"{namespace_id:0{spec['ns_bits']}b}"
        f"{loc_int:0{spec['loc_bits']}b}"
    )
    if len(raw_bitstring) != spec["data_bits"]:
        raise AssertionError("Internal payload bit length mismatch")

    return WatermarkPayloadV1(
        protocol_version=protocol_version,
        namespace_id=namespace_id,
        locator_hex=norm_hex,
        trustmark_ecc_schema_id=ecc_schema_id,
        bit_length=spec["data_bits"],
        raw_bitstring=raw_bitstring,
    )


def generate_random_locator_payload(namespace_id: int = 1, ecc_schema_id: int = 1) -> WatermarkPayloadV1:
    if ecc_schema_id not in TRUSTMARK_SCHEMAS:
        raise ValueError(f"Unsupported TrustMark ECC schema id: {ecc_schema_id}")
    loc_bytes = TRUSTMARK_SCHEMAS[ecc_schema_id]["loc_bits"] // 8
    raw = secrets.token_bytes(loc_bytes)
    # Use integer nibble packing to support 60-bit (`BCH_3`) too if ever selected
    expected_hex_len = TRUSTMARK_SCHEMAS[ecc_schema_id]["loc_bits"] // 4
    hex_str = raw.hex()[:expected_hex_len]
    if len(hex_str) < expected_hex_len:
        hex_str = (secrets.token_hex(expected_hex_len // 2 + 1))[:expected_hex_len]
    return encode_locator_payload(1, namespace_id, hex_str, ecc_schema_id=ecc_schema_id)


def parse_raw_bitstring(raw_bitstring: str, ecc_schema_id: int) -> WatermarkPayloadV1:
    if ecc_schema_id not in TRUSTMARK_SCHEMAS:
        raise ValueError(f"Unsupported TrustMark ECC schema id: {ecc_schema_id}")
    spec = TRUSTMARK_SCHEMAS[ecc_schema_id]
    if len(raw_bitstring) != spec["data_bits"] or any(ch not in "01" for ch in raw_bitstring):
        raise ValueError("Malformed bitstring length or characters")

    v_end = spec["ver_bits"]
    ns_end = v_end + spec["ns_bits"]
    ver = int(raw_bitstring[:v_end], 2)
    ns = int(raw_bitstring[v_end:ns_end], 2)
    loc_int = int(raw_bitstring[ns_end:], 2)
    loc_hex = f"{loc_int:0{spec['loc_bits'] // 4}x}"
    return encode_locator_payload(ver, ns, loc_hex, ecc_schema_id=ecc_schema_id)


def encode_bitstream_trustmark(data_bits_str: str, ecc_schema_id: int = 1) -> np.ndarray:
    """Packs `data_bits` + BCH parity + 4-bit version into TrustMark's 100-float codeword."""
    if ecc_schema_id not in TRUSTMARK_SCHEMAS:
        raise ValueError(f"Unsupported schema {ecc_schema_id}")
    spec = TRUSTMARK_SCHEMAS[ecc_schema_id]
    bch = _get_bch(spec["t"])
    data_bitcount = spec["data_bits"]
    ecc_bitcount = spec["ecc_bits"]
    if len(data_bits_str) != data_bitcount or any(c not in "01" for c in data_bits_str):
        raise ValueError(f"Expected {data_bitcount} binary bits, got len={len(data_bits_str)}")

    pad_d = (8 - len(data_bits_str) % 8) % 8
    padded_d = data_bits_str + ("0" * pad_d)
    padded_bytes = bytearray(int(padded_d[i : i + 8], 2) for i in range(0, len(padded_d), 8))
    ecc = bch.encode(padded_bytes)
    packet_e = "".join(format(x, "08b") for x in ecc)[:ecc_bitcount]
    if len(packet_e) + data_bitcount + 4 != 100:
        raise AssertionError("100-bit codeword framing mismatch")
    packet_v = f"{ecc_schema_id:04b}"
    full_str = data_bits_str + packet_e + packet_v
    return np.array([float(int(c)) for c in full_str], dtype=np.float32)


def decode_bitstream_trustmark(packet_bits: np.ndarray) -> tuple[str, bool, int, int]:
    """Decodes 100 binary bits -> (data_bitstring, ecc_ok, schema_id, bitflips_corrected)."""
    arr = np.asarray(packet_bits).reshape(-1)
    if arr.shape[0] != 100:
        return "", False, -1, -1
    packet = "".join("1" if float(b) > 0.5 else "0" for b in arr)
    schema_id = int(packet[-4:], 2)
    if schema_id not in TRUSTMARK_SCHEMAS:
        return "", False, schema_id, -1

    spec = TRUSTMARK_SCHEMAS[schema_id]
    d_len = spec["data_bits"]
    e_len = spec["ecc_bits"]
    packet_d = packet[:d_len]
    packet_e = packet[d_len : d_len + e_len]
    bch = deepcopy(_get_bch(spec["t"]))

    pad_d = (8 - len(packet_d) % 8) % 8
    pad_e = (8 - len(packet_e) % 8) % 8
    b_data = bytearray(int((packet_d + "0" * pad_d)[i : i + 8], 2) for i in range(0, d_len + pad_d, 8))
    b_ecc = bytearray(int((packet_e + "0" * pad_e)[i : i + 8], 2) for i in range(0, e_len + pad_e, 8))

    if len(b_ecc) != bch.get_ecc_bytes():
        return "", False, schema_id, -1
    bitflips = bch.decode(b_data, b_ecc)
    # Same trailing zero-padding invariant check as TrustMark DataLayer
    if bitflips != -1 and pad_d and (b_data[-1] & ((1 << pad_d) - 1)):
        bitflips = -1

    recovered_d = "".join(format(x, "08b") for x in b_data)[:d_len]
    if bitflips == -1:
        return recovered_d, False, schema_id, -1
    return recovered_d, True, schema_id, int(bitflips)


def decode_locator_payload(packet_bits: np.ndarray) -> tuple[WatermarkPayloadV1 | None, bool, int]:
    """Decodes BCH packet AND strictly validates WatermarkPayloadV1 header/namespace."""
    raw_d, ecc_ok, schema_id, _flips = decode_bitstream_trustmark(packet_bits)
    if not ecc_ok:
        return None, False, -1
    try:
        parsed = parse_raw_bitstring(raw_d, schema_id)
        return parsed, True, parsed.protocol_version
    except ValueError:
        return None, False, -1
