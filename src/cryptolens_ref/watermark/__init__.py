"""CRYPTOLENS Mission 04 Watermark & Offline Provenance Recovery Package."""

from .backend import OfflineTrustMarkOnnxBackend
from .classical import ClassicalDctQimBackend, WatermarkDecodeResult
from .payload import (
    TRUSTMARK_SCHEMAS,
    WatermarkPayloadV1,
    decode_bitstream_trustmark,
    decode_locator_payload,
    encode_bitstream_trustmark,
    encode_locator_payload,
    generate_random_locator_payload,
    parse_raw_bitstring,
)
from .registry import OfflineProvenanceRegistry, RecoveredProvenanceResult, RegistryLookupResult
from .reporting import normalize_watermark_observations

__all__ = [
    "ClassicalDctQimBackend",
    "OfflineProvenanceRegistry",
    "OfflineTrustMarkOnnxBackend",
    "RecoveredProvenanceResult",
    "RegistryLookupResult",
    "TRUSTMARK_SCHEMAS",
    "WatermarkDecodeResult",
    "WatermarkPayloadV1",
    "decode_bitstream_trustmark",
    "decode_locator_payload",
    "encode_bitstream_trustmark",
    "encode_locator_payload",
    "generate_random_locator_payload",
    "normalize_watermark_observations",
    "parse_raw_bitstring",
]
