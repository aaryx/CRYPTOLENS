"""Real Offline TrustMark Variant Q ONNX Watermark Backend (`M04-T03`, `M04-T07`).

Strictly enforces offline loading from a SHA-256-verified `models/model-lock.json`
without pickle/PyTorch deserialization or network egress (`CWE-502` / `TB-3` / `TB-5`).
Matches Adobe TrustMark (`adobe/trustmark` MIT) tensor contracts, center-crop rules,
per-channel zero-mean residual removal, and feathered blending.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

from .classical import WatermarkDecodeResult
from .payload import (
    TRUSTMARK_SCHEMAS,
    WatermarkPayloadV1,
    decode_bitstream_trustmark,
    encode_bitstream_trustmark,
    parse_raw_bitstring,
)

MODEL_RESOLUTION = 256
ASPECT_RATIO_LIM = 2.0
FEATHERING_RESIDUAL = 0.01
MAX_TOTAL_PIXELS = 24_000_000
MIN_DIMENSION_PX = 16


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _resize_float_hwc(arr: np.ndarray, size: tuple[int, int]) -> np.ndarray:
    w, h = size
    out = np.empty((h, w, arr.shape[2]), dtype=np.float32)
    for c in range(arr.shape[2]):
        band = Image.fromarray(arr[:, :, c].astype(np.float32), mode="F")
        out[:, :, c] = np.asarray(band.resize((w, h), Image.BILINEAR), dtype=np.float32)
    return out


def _pil_to_model_input(img: Image.Image, resolution: int = MODEL_RESOLUTION) -> np.ndarray:
    resized = img.resize((resolution, resolution), Image.BILINEAR)
    arr = np.asarray(resized, dtype=np.float32) / 255.0 * 2.0 - 1.0
    return arr.transpose(2, 0, 1)[None].copy()


def _crop_region_for_processing(image: Image.Image) -> tuple[Image.Image, int, int, int, int]:
    w, h = image.size
    aspect = (w / h) if w >= h else (h / w)
    if aspect > ASPECT_RATIO_LIM:
        sq = min(w, h)
        left = (w - sq) // 2
        top = (h - sq) // 2
        right = left + sq
        bottom = top + sq
    else:
        left, top, right, bottom = 0, 0, w, h
    return image.crop((left, top, right, bottom)), top, bottom, left, right


def _feather_paste(cover_im: np.ndarray, wm_image: np.ndarray, top: int, bottom: int, left: int, right: int) -> np.ndarray:
    out = cover_im.copy()
    out[top:bottom, left:right, :] = np.clip(np.round(wm_image), 0, 255).astype(np.uint8)
    region_w = right - left
    region_h = bottom - top
    feather_size = min(50, max(1, int(min(region_w, region_h) * FEATHERING_RESIDUAL)), region_h, region_w)
    for i in range(feather_size):
        alpha = (i + 1) / feather_size
        out[top + i, left:right, :] = np.clip(
            np.round(alpha * wm_image[i, :, :] + (1.0 - alpha) * cover_im[top + i, left:right, :]), 0, 255
        ).astype(np.uint8)
        wm_row = region_h - 1 - i
        out[bottom - 1 - i, left:right, :] = np.clip(
            np.round(alpha * wm_image[wm_row, :, :] + (1.0 - alpha) * cover_im[bottom - 1 - i, left:right, :]), 0, 255
        ).astype(np.uint8)
        out[top:bottom, left + i, :] = np.clip(
            np.round(alpha * wm_image[:, i, :] + (1.0 - alpha) * cover_im[top:bottom, left + i, :]), 0, 255
        ).astype(np.uint8)
        wm_col = region_w - 1 - i
        out[top:bottom, right - 1 - i, :] = np.clip(
            np.round(alpha * wm_image[:, wm_col, :] + (1.0 - alpha) * cover_im[top:bottom, right - 1 - i, :]), 0, 255
        ).astype(np.uint8)
    return out


class OfflineTrustMarkOnnxBackend:
    """Offline TrustMark Variant Q ONNX encoder/decoder with lockfile SHA-256 verification."""

    algorithm = "com.adobe.trustmark.Q"
    model_version = "trustmark-Q-onnx-4c60b9fd"

    def __init__(
        self,
        encoder_path: Path,
        decoder_path: Path,
        encoder_sha256: str,
        decoder_sha256: str,
        logit_margin_threshold: float = 0.0,
    ) -> None:
        import onnxruntime as ort

        self.encoder_path = encoder_path
        self.decoder_path = decoder_path
        self.encoder_sha256 = encoder_sha256
        self.decoder_sha256 = decoder_sha256
        self.logit_margin_threshold = float(logit_margin_threshold)

        if encoder_path.is_symlink() or decoder_path.is_symlink():
            raise ValueError("Symlink ONNX model artifact rejected")
        if max(encoder_path.stat().st_size, decoder_path.stat().st_size) > 128 * 1024 * 1024:
            raise ValueError("ONNX model artifact exceeds 128 MiB limit")
        actual_enc = _sha256_file(encoder_path)
        if actual_enc != encoder_sha256:
            raise ValueError(f"Encoder ONNX SHA-256 mismatch: {actual_enc} != {encoder_sha256}")
        actual_dec = _sha256_file(decoder_path)
        if actual_dec != decoder_sha256:
            raise ValueError(f"Decoder ONNX SHA-256 mismatch: {actual_dec} != {decoder_sha256}")

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 4
        opts.inter_op_num_threads = 1
        self._enc_sess = ort.InferenceSession(str(encoder_path), sess_options=opts, providers=["CPUExecutionProvider"])
        self._dec_sess = ort.InferenceSession(str(decoder_path), sess_options=opts, providers=["CPUExecutionProvider"])

        self._enc_in0, self._enc_in1 = [i.name for i in self._enc_sess.get_inputs()]
        self._enc_out = self._enc_sess.get_outputs()[0].name
        self._dec_in = self._dec_sess.get_inputs()[0].name
        self._dec_out = self._dec_sess.get_outputs()[0].name

    @classmethod
    def from_lockfile(
        cls,
        lock_path: Path,
        repo_root: Path | None = None,
        logit_margin_threshold: float = 0.0,
    ) -> "OfflineTrustMarkOnnxBackend":
        if not lock_path.exists():
            raise FileNotFoundError(f"Missing model lockfile: {lock_path}")
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        base = repo_root if repo_root is not None else lock_path.resolve().parents[1]
        by_role: dict[str, dict[str, Any]] = {}
        for item in lock.get("artifacts", []):
            by_role[item["role"]] = item
        if "encoder" not in by_role or "decoder" not in by_role:
            raise ValueError("Lockfile missing encoder or decoder artifact entries")

        enc_item = by_role["encoder"]
        dec_item = by_role["decoder"]
        enc_path = (base / enc_item["local_path"]).resolve()
        dec_path = (base / dec_item["local_path"]).resolve()
        if not enc_path.is_relative_to(base.resolve()) or not dec_path.is_relative_to(base.resolve()):
            raise ValueError("Model lockfile path escapes repository root")
        if not enc_path.exists() or not dec_path.exists():
            raise FileNotFoundError("Locked ONNX artifact file missing locally")

        return cls(
            encoder_path=enc_path,
            decoder_path=dec_path,
            encoder_sha256=enc_item["sha256"],
            decoder_sha256=dec_item["sha256"],
            logit_margin_threshold=logit_margin_threshold,
        )

    @staticmethod
    def _validate_bounds(image: Image.Image) -> Image.Image:
        if not isinstance(image, Image.Image):
            raise ValueError("Expected PIL Image")
        w, h = image.size
        if min(w, h) < MIN_DIMENSION_PX:
            raise ValueError(f"Image {w}x{h} below min_dimension_px={MIN_DIMENSION_PX}")
        if w * h > MAX_TOTAL_PIXELS:
            raise ValueError(f"Image {w}x{h} exceeds max_total_pixels={MAX_TOTAL_PIXELS}")
        return image

    def encode(
        self,
        image: Image.Image,
        payload: WatermarkPayloadV1,
        strength: float = 1.0,
        creator_opt_in: bool = True,
    ) -> Image.Image:
        if not creator_opt_in:
            raise ValueError("Persistent watermark embedding requires explicit creator_opt_in=True (INV-WM-08)")
        if not np.isfinite(strength) or strength <= 0.0 or strength > 3.0:
            raise ValueError(f"strength must be finite in (0.0, 3.0], got {strength!r}")
        self._validate_bounds(image)

        orig_mode = image.mode
        rgb = image.convert("RGB")
        secret = encode_bitstream_trustmark(payload.raw_bitstring, payload.trustmark_ecc_schema_id)[None, :].astype(np.float32)

        crop_im, top, bottom, left, right = _crop_region_for_processing(rgb)
        cw, ch = crop_im.size
        cover_nchw = _pil_to_model_input(crop_im, MODEL_RESOLUTION)
        stego_nchw = self._enc_sess.run([self._enc_out], {self._enc_in0: cover_nchw, self._enc_in1: secret})[0]
        if not np.all(np.isfinite(stego_nchw)):
            raise RuntimeError("Encoder produced non-finite tensor outputs")

        stego_hwc = np.clip(stego_nchw, -1.0, 1.0)[0].transpose(1, 2, 0)
        cover_hwc = cover_nchw[0].transpose(1, 2, 0)
        residual = stego_hwc - cover_hwc
        residual = residual - residual.mean(axis=(0, 1), keepdims=True)
        residual_full = _resize_float_hwc(residual, (cw, ch))

        crop_arr = np.asarray(crop_im, dtype=np.float32)
        stego_full = np.clip(residual_full * float(strength) + crop_arr / 127.5 - 1.0, -1.0, 1.0) * 127.5 + 127.5
        stego_rgb_arr = _feather_paste(np.asarray(rgb, dtype=np.uint8), stego_full, top, bottom, left, right)
        out_img = Image.fromarray(stego_rgb_arr, mode="RGB")
        if orig_mode == "RGBA":
            out_rgba = out_img.convert("RGBA")
            out_rgba.putalpha(image.split()[-1])
            return out_rgba
        return out_img

    def decode_raw_logits(self, image: Image.Image) -> np.ndarray:
        self._validate_bounds(image)
        rgb = image.convert("RGB")
        crop_im, _, _, _, _ = _crop_region_for_processing(rgb)
        inp = _pil_to_model_input(crop_im, MODEL_RESOLUTION)
        logits = self._dec_sess.run([self._dec_out], {self._dec_in: inp})[0]
        if not np.all(np.isfinite(logits)):
            raise ValueError("Decoder produced non-finite (NaN/Inf) logits")
        return np.asarray(logits, dtype=np.float32).reshape(-1)

    def decode(
        self,
        image: Image.Image,
        expected_bitstring: str | None = None,
    ) -> WatermarkDecodeResult:
        try:
            logits = self.decode_raw_logits(image)
        except Exception as exc:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=None,
                confidence_margin=0.0,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"ANALYSIS_FAILED: {exc}",
            )

        if logits.shape != (100,):
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=None,
                confidence_margin=0.0,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"UNEXPECTED_OUTPUT_SHAPE: {logits.shape}",
            )

        mean_abs_logit = float(np.mean(np.abs(logits)))
        bits = (logits > 0.0).astype(np.uint8)

        raw_d, ecc_ok, schema_id, bitflips = decode_bitstream_trustmark(bits)
        ber: float | None = None
        if expected_bitstring is not None and schema_id in TRUSTMARK_SCHEMAS:
            exp_len = TRUSTMARK_SCHEMAS[schema_id]["data_bits"]
            if len(expected_bitstring) == exp_len and len(raw_d) == exp_len:
                ber = sum(a != b for a, b in zip(raw_d, expected_bitstring)) / exp_len

        if mean_abs_logit < self.logit_margin_threshold:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=ber,
                confidence_margin=mean_abs_logit,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"BELOW_LOGIT_MARGIN_THRESHOLD ({mean_abs_logit:.3f} < {self.logit_margin_threshold:.3f})",
            )

        if not ecc_ok:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=ber,
                confidence_margin=mean_abs_logit,
                bitflips_corrected=-1,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail="WATERMARK_NOT_DETECTED_OR_ECC_FAILED",
            )

        try:
            parsed = parse_raw_bitstring(raw_d, schema_id)
        except ValueError as exc:
            return WatermarkDecodeResult(
                detected=False,
                payload=None,
                ber=ber,
                confidence_margin=mean_abs_logit,
                bitflips_corrected=bitflips,
                algorithm=self.algorithm,
                model_version=self.model_version,
                status_detail=f"UNSUPPORTED_OR_RESERVED_PAYLOAD: {exc}",
            )

        return WatermarkDecodeResult(
            detected=True,
            payload=parsed,
            ber=ber if ber is not None else 0.0,
            confidence_margin=mean_abs_logit,
            bitflips_corrected=bitflips,
            algorithm=self.algorithm,
            model_version=self.model_version,
            status_detail=f"WATERMARK_DETECTED (schema={schema_id}, flips={bitflips})",
        )
