"""Classical non-neural 8x8 DCT QIM watermarking baseline (`cryptolens.dct_qim.v1`, `M04-T06`).

Deterministic frequency-domain baseline intended strictly for controlled experimental
comparison against learned neural watermarks. Provides ZERO cryptographic security.
"""

from __future__ import annotations

from dataclasses import dataclass
import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn

from .payload import WatermarkPayloadV1, encode_locator_payload, parse_raw_bitstring

SUPPORTED_CLASSIC_BITLEN = 61
_QIM_PAIR = ((3, 2), (2, 3))  # Mid-band AC DCT coefficient pair in 8x8 block


@dataclass(frozen=True)
class WatermarkDecodeResult:
    detected: bool
    payload: WatermarkPayloadV1 | None
    ber: float | None
    confidence_margin: float
    bitflips_corrected: int
    algorithm: str
    model_version: str
    status_detail: str


def _permute_block_indices(n_blocks: int, seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    return rng.permutation(n_blocks)


class ClassicalDctQimBackend:
    """Quantization Index Modulation (QIM) over 8x8 Y-channel mid-band DCT coefficients."""

    algorithm = "cryptolens.dct_qim.v1"
    model_version = "dct-qim-v1.0.0"

    def __init__(self, delta: float = 28.0, seed: int = 0x43525950, min_dim: int = 64) -> None:
        if delta <= 0 or not np.isfinite(delta):
            raise ValueError("delta must be positive finite")
        self.delta = float(delta)
        self.seed = int(seed)
        self.min_dim = int(min_dim)

    def _validate_image(self, image: Image.Image) -> Image.Image:
        if not isinstance(image, Image.Image):
            raise ValueError("Expected PIL Image")
        w, h = image.size
        if min(w, h) < self.min_dim:
            raise ValueError(f"Image {w}x{h} below minimum classical baseline dimension {self.min_dim}")
        if w * h > 24_000_000:
            raise ValueError(f"Image {w}x{h} exceeds 24M max_total_pixels")
        return image

    @staticmethod
    def _qim_embed_scalar(coeff: float, bit: int, delta: float) -> float:
        d = delta
        # Chen & Wornell scalar dithered QIM partition: bit 0 -> k*d - d/4, bit 1 -> k*d + d/4
        offset = -0.25 * d if bit == 0 else 0.25 * d
        q = np.round((coeff - offset) / d) * d + offset
        return float(q)

    @staticmethod
    def _qim_detect_scalar(coeff: float, delta: float) -> tuple[int, float]:
        d = delta
        c0 = np.round((coeff + 0.25 * d) / d) * d - 0.25 * d
        c1 = np.round((coeff - 0.25 * d) / d) * d + 0.25 * d
        dist0 = abs(coeff - c0)
        dist1 = abs(coeff - c1)
        bit = 0 if dist0 <= dist1 else 1
        margin = abs(dist0 - dist1) / d
        return bit, float(margin)

    def encode(self, image: Image.Image, payload: WatermarkPayloadV1) -> Image.Image:
        self._validate_image(image)
        if payload.bit_length != SUPPORTED_CLASSIC_BITLEN:
            raise ValueError(f"Classical baseline requires 61-bit payload, got {payload.bit_length}")

        orig_mode = image.mode
        rgb = image.convert("RGB")
        ycbcr = rgb.convert("YCbCr")
        arr = np.asarray(ycbcr, dtype=np.float32).copy()
        y_chan = arr[:, :, 0]
        h, w = y_chan.shape
        by, bx = h // 8, w // 8
        n_blocks = by * bx
        if n_blocks < SUPPORTED_CLASSIC_BITLEN:
            raise ValueError("Not enough 8x8 blocks to embed 61-bit payload")

        rep = 3 if n_blocks >= 3 * SUPPORTED_CLASSIC_BITLEN else 1
        bits = [int(c) for c in payload.raw_bitstring]
        perm = _permute_block_indices(n_blocks, self.seed)

        for r_idx in range(rep):
            for b_i, bit in enumerate(bits):
                flat_blk = int(perm[r_idx * SUPPORTED_CLASSIC_BITLEN + b_i])
                r, c = divmod(flat_blk, bx)
                y0, x0 = r * 8, c * 8
                block = y_chan[y0 : y0 + 8, x0 : x0 + 8]
                dct = dctn(block, type=2, norm="ortho")
                for u, v in _QIM_PAIR:
                    dct[u, v] = self._qim_embed_scalar(dct[u, v], bit, self.delta)
                y_chan[y0 : y0 + 8, x0 : x0 + 8] = np.clip(idctn(dct, type=2, norm="ortho"), 0.0, 255.0)

        arr[:, :, 0] = np.clip(np.round(y_chan), 0, 255)
        out_rgb = Image.fromarray(arr.astype(np.uint8), mode="YCbCr").convert("RGB")
        if orig_mode == "L":
            return out_rgb.convert("L")
        if orig_mode == "RGBA":
            alpha = image.split()[-1]
            out_rgba = out_rgb.convert("RGBA")
            out_rgba.putalpha(alpha)
            return out_rgba
        return out_rgb

    def decode(self, image: Image.Image, expected_bitstring: str | None = None) -> WatermarkDecodeResult:
        try:
            self._validate_image(image)
        except ValueError as exc:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=None,
                confidence_margin=0.0,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"UNSUPPORTED_INPUT: {exc}",
            )

        ycbcr = image.convert("RGB").convert("YCbCr")
        y_chan = np.asarray(ycbcr, dtype=np.float32)[:, :, 0]
        h, w = y_chan.shape
        by, bx = h // 8, w // 8
        n_blocks = by * bx
        if n_blocks < SUPPORTED_CLASSIC_BITLEN:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=None,
                confidence_margin=0.0,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail="UNSUPPORTED_DIMENSIONS",
            )

        rep = 3 if n_blocks >= 3 * SUPPORTED_CLASSIC_BITLEN else 1
        perm = _permute_block_indices(n_blocks, self.seed)

        recovered_bits: list[str] = []
        margins: list[float] = []
        pair_agreements = 0
        for b_i in range(SUPPORTED_CLASSIC_BITLEN):
            votes = 0
            local_margins: list[float] = []
            for r_idx in range(rep):
                flat_blk = int(perm[r_idx * SUPPORTED_CLASSIC_BITLEN + b_i])
                r, c = divmod(flat_blk, bx)
                y0, x0 = r * 8, c * 8
                dct = dctn(y_chan[y0 : y0 + 8, x0 : x0 + 8], type=2, norm="ortho")
                b0, m0 = self._qim_detect_scalar(dct[_QIM_PAIR[0]], self.delta)
                b1, m1 = self._qim_detect_scalar(dct[_QIM_PAIR[1]], self.delta)
                if b0 == b1:
                    pair_agreements += 1
                votes += b0 + b1
                local_margins.append(0.5 * (m0 + m1))
            bit = 1 if votes >= rep else 0
            recovered_bits.append(str(bit))
            margins.append(float(np.mean(local_margins)))

        bitstr = "".join(recovered_bits)
        ber: float | None = None
        if expected_bitstring is not None and len(expected_bitstring) == SUPPORTED_CLASSIC_BITLEN:
            ber = sum(a != b for a, b in zip(bitstr, expected_bitstring)) / SUPPORTED_CLASSIC_BITLEN

        agreement_rate = pair_agreements / (SUPPORTED_CLASSIC_BITLEN * rep)
        mean_margin = float(np.mean(margins))

        try:
            parsed = parse_raw_bitstring(bitstr, ecc_schema_id=1)
        except ValueError:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=ber,
                confidence_margin=mean_margin,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"PAYLOAD_INVALID_OR_ABSENT (pair_agreement={agreement_rate:.2f})",
            )

        # Threshold gate requiring strong pair agreement (>= 0.72) to curb uniform-noise false positives
        if agreement_rate < 0.72:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=ber,
                confidence_margin=mean_margin,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"WATERMARK_NOT_DETECTED (pair_agreement={agreement_rate:.2f} < 0.72)",
            )

        return WatermarkDecodeResult(
            detected=True,
            payload=parsed,
            ber=ber if ber is not None else 0.0,
            confidence_margin=mean_margin,
            bitflips_corrected=0,
            algorithm=self.algorithm,
            model_version=self.model_version,
            status_detail=f"WATERMARK_DETECTED (pair_agreement={agreement_rate:.2f})",
        )
