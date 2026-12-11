"""Canonical forensic image preprocessing and invertible coordinate alignment (FORENSIC_CANON_V1)."""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from PIL import Image, ImageOps


FORENSIC_CANON_PROFILE_ID = "FORENSIC_CANON_V1"


class ForensicPreprocessError(Exception):
    """Structured non-resource decoding/format error in passive forensic preprocessing."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ForensicResourceError(ForensicPreprocessError):
    """Bounded parser/resource limit violation."""


@dataclass(frozen=True)
class PreprocessLimits:
    max_encoded_bytes: int = 32 * 1024 * 1024
    max_width: int = 8192
    max_height: int = 8192
    max_pixels: int = 16_777_216
    max_decoded_bytes: int = 16_777_216 * 4
    max_direct_side: int = 1536


@dataclass(frozen=True)
class CanonicalForensicImage:
    profile_id: str
    asset_sha256: str
    source_format: str
    raw_mode: str
    raw_shape: tuple[int, int]
    oriented_shape: tuple[int, int]
    exif_orientation: int
    had_alpha: bool
    has_fully_transparent_pixels: bool
    was_grayscale: bool
    has_icc_profile: bool
    warnings: tuple[str, ...]
    oriented_rgb: np.ndarray


@dataclass(frozen=True)
class ModelLayoutPlan:
    mode: str
    oriented_shape: tuple[int, int]
    valid_input_shape: tuple[int, int]
    model_input_shape: tuple[int, int]
    scale_y: float
    scale_x: float
    pad_bottom: int
    pad_right: int
    model_input_rgb: np.ndarray


@dataclass(frozen=True)
class AlignedSpatialMap:
    map: np.ndarray
    native_output_shape: tuple[int, int]
    aligned_shape: tuple[int, int]
    upsampled_for_alignment: bool
    interpolation: str


def _detect_magic(data: bytes) -> str:
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if len(data) >= 6 and (data[:6] in (b"GIF87a", b"GIF89a")):
        return "GIF"
    return "UNKNOWN"


def _apply_exif_orientation(arr: np.ndarray, orientation: int) -> np.ndarray:
    """Apply EXIF tag 1..8 consistently across NumPy pixel/map arrays."""
    if orientation == 1:
        return arr.copy()
    if orientation == 2:
        return np.fliplr(arr).copy()
    if orientation == 3:
        return np.rot90(arr, 2).copy()
    if orientation == 4:
        return np.flipud(arr).copy()
    if orientation == 5:
        return np.swapaxes(arr, 0, 1).copy()
    if orientation == 6:
        # 90 CW = 270 CCW = rot90(..., k=3)
        return np.rot90(arr, 3).copy()
    if orientation == 7:
        return np.rot90(np.fliplr(arr), 1).copy()
    if orientation == 8:
        # 270 CW = 90 CCW = rot90(..., k=1)
        return np.rot90(arr, 1).copy()
    return arr.copy()


def invert_exif_transform(oriented_map: np.ndarray, exif_orientation: int) -> np.ndarray:
    """Map an array in viewer-oriented space back to raw stored sensor coordinates."""
    if exif_orientation == 1:
        return oriented_map.copy()
    if exif_orientation == 2:
        return np.fliplr(oriented_map).copy()
    if exif_orientation == 3:
        return np.rot90(oriented_map, 2).copy()
    if exif_orientation == 4:
        return np.flipud(oriented_map).copy()
    if exif_orientation == 5:
        return np.swapaxes(oriented_map, 0, 1).copy()
    if exif_orientation == 6:
        return np.rot90(oriented_map, 1).copy()
    if exif_orientation == 7:
        return np.fliplr(np.rot90(oriented_map, 3)).copy()
    if exif_orientation == 8:
        return np.rot90(oriented_map, 3).copy()
    return oriented_map.copy()


def canonicalize_for_forensics(
    encoded_bytes: bytes,
    limits: PreprocessLimits | None = None,
) -> CanonicalForensicImage:
    """Decode and canonicalize encoded image bytes under strict bounds."""
    cfg = limits or PreprocessLimits()
    if not isinstance(encoded_bytes, (bytes, bytearray, memoryview)):
        raise ForensicPreprocessError("FORENSIC_INVALID_INPUT", "Expected bytes-like encoded media")
    raw_bytes = bytes(encoded_bytes)
    if len(raw_bytes) == 0:
        raise ForensicPreprocessError("FORENSIC_EMPTY_INPUT", "Empty media buffer")
    if len(raw_bytes) > cfg.max_encoded_bytes:
        raise ForensicResourceError(
            "FORENSIC_LIMIT_ENCODED_BYTES",
            f"Encoded size {len(raw_bytes)} exceeds limit {cfg.max_encoded_bytes}",
        )

    magic = _detect_magic(raw_bytes)
    if magic == "UNKNOWN":
        raise ForensicPreprocessError("FORENSIC_DECODE_FAILED", "Unrecognized image file signature")

    asset_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    warnings: list[str] = []

    try:
        # Temporarily guard PIL decompression bomb relative to configured limits
        prev_max = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = max(1, cfg.max_pixels * 2)
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                n_frames = getattr(img, "n_frames", 1)
                if n_frames > 1:
                    raise ForensicPreprocessError(
                        "UNSUPPORTED_MULTIFRAME",
                        f"Animated/multi-frame media ({n_frames} frames) is out of scope",
                    )
                fmt = (img.format or magic).upper()
                if fmt not in ("JPEG", "PNG", "WEBP"):
                    raise ForensicPreprocessError("UNSUPPORTED_FORMAT", f"Unsupported forensic format: {fmt}")
                w, h = img.size
                if w <= 0 or h <= 0:
                    raise ForensicPreprocessError("FORENSIC_INVALID_DIMENSIONS", f"Invalid dimensions {w}x{h}")
                if w > cfg.max_width or h > cfg.max_height:
                    raise ForensicResourceError(
                        "FORENSIC_LIMIT_DIMENSIONS",
                        f"Dimensions {w}x{h} exceed limits {cfg.max_width}x{cfg.max_height}",
                    )
                total_pixels = w * h
                if total_pixels > cfg.max_pixels:
                    raise ForensicResourceError(
                        "FORENSIC_LIMIT_MAX_PIXELS",
                        f"Total pixels {total_pixels} exceed limit {cfg.max_pixels}",
                    )
                decoded_est = total_pixels * 4
                if decoded_est > cfg.max_decoded_bytes:
                    raise ForensicResourceError(
                        "FORENSIC_LIMIT_DECODED_BYTES",
                        f"Estimated decoded bytes {decoded_est} exceed limit {cfg.max_decoded_bytes}",
                    )

                exif = img.getexif()
                raw_orient = int(exif.get(0x0112, 1)) if exif is not None else 1
                orientation = raw_orient if 1 <= raw_orient <= 8 else 1
                if raw_orient != orientation:
                    warnings.append(f"Invalid EXIF orientation tag {raw_orient}; defaulted to 1.")

                raw_mode = img.mode
                has_icc = bool(img.info.get("icc_profile"))
                if has_icc:
                    warnings.append("ICC profile present; raw pixel values retained without color conversion.")

                img.load()
                had_alpha = raw_mode in ("RGBA", "LA", "PA") or (raw_mode == "P" and "transparency" in img.info)
                has_fully_transparent = False
                was_grayscale = raw_mode in ("L", "1", "LA")

                if had_alpha:
                    rgba = np.asarray(img.convert("RGBA"), dtype=np.uint8)
                    alpha = rgba[:, :, 3]
                    has_fully_transparent = bool(np.any(alpha == 0))
                    # Composite deterministically over black while reporting alpha flattening
                    rgb_f = rgba[:, :, :3].astype(np.float32) * (alpha[:, :, None].astype(np.float32) / 255.0)
                    raw_rgb = np.clip(np.round(rgb_f), 0, 255).astype(np.uint8)
                    warnings.append("Alpha channel composited over black (0,0,0); underlying transparent RGB not evaluated.")
                else:
                    if was_grayscale:
                        warnings.append("Grayscale source replicated to 3 RGB channels; chromatic forensic cues absent.")
                    raw_rgb = np.asarray(img.convert("RGB"), dtype=np.uint8)
        finally:
            Image.MAX_IMAGE_PIXELS = prev_max
    except ForensicPreprocessError:
        raise
    except Image.DecompressionBombError as exc:
        raise ForensicResourceError("FORENSIC_LIMIT_DECOMPRESSION_BOMB", str(exc)) from exc
    except Exception as exc:
        raise ForensicPreprocessError("FORENSIC_DECODE_FAILED", f"Failed to decode image: {exc}") from exc

    raw_shape = (int(raw_rgb.shape[0]), int(raw_rgb.shape[1]))
    oriented_rgb = _apply_exif_orientation(raw_rgb, orientation)
    oriented_shape = (int(oriented_rgb.shape[0]), int(oriented_rgb.shape[1]))

    return CanonicalForensicImage(
        profile_id=FORENSIC_CANON_PROFILE_ID,
        asset_sha256=asset_sha256,
        source_format=fmt,
        raw_mode=raw_mode,
        raw_shape=raw_shape,
        oriented_shape=oriented_shape,
        exif_orientation=orientation,
        had_alpha=had_alpha,
        has_fully_transparent_pixels=has_fully_transparent,
        was_grayscale=was_grayscale,
        has_icc_profile=has_icc,
        warnings=tuple(warnings),
        oriented_rgb=np.ascontiguousarray(oriented_rgb, dtype=np.uint8),
    )


def _pad_array_edge_or_reflect(rgb: np.ndarray, pad_bottom: int, pad_right: int) -> np.ndarray:
    if pad_bottom == 0 and pad_right == 0:
        return rgb
    mode = "reflect" if rgb.shape[0] >= max(2, pad_bottom + 1) and rgb.shape[1] >= max(2, pad_right + 1) else "edge"
    return np.pad(rgb, ((0, pad_bottom), (0, pad_right), (0, 0)), mode=mode)


def prepare_model_layout(
    canon: CanonicalForensicImage,
    *,
    mode: str = "direct_native",
    align: int = 8,
    target_hw: tuple[int, int] | None = None,
) -> ModelLayoutPlan:
    """Prepare deterministic model input layout with exact forward/inverse geometry."""
    h_o, w_o = canon.oriented_shape
    rgb = canon.oriented_rgb

    if mode == "direct_native":
        return ModelLayoutPlan(
            mode=mode,
            oriented_shape=(h_o, w_o),
            valid_input_shape=(h_o, w_o),
            model_input_shape=(h_o, w_o),
            scale_y=1.0,
            scale_x=1.0,
            pad_bottom=0,
            pad_right=0,
            model_input_rgb=rgb,
        )

    if mode == "direct_multiple_pad":
        if align < 1:
            raise ValueError("align must be >= 1")
        pad_b = (align - (h_o % align)) % align
        pad_r = (align - (w_o % align)) % align
        padded = _pad_array_edge_or_reflect(rgb, pad_b, pad_r)
        return ModelLayoutPlan(
            mode=mode,
            oriented_shape=(h_o, w_o),
            valid_input_shape=(h_o, w_o),
            model_input_shape=(h_o + pad_b, w_o + pad_r),
            scale_y=1.0,
            scale_x=1.0,
            pad_bottom=pad_b,
            pad_right=pad_r,
            model_input_rgb=np.ascontiguousarray(padded, dtype=np.uint8),
        )

    if mode == "aspect_letterbox":
        if target_hw is None:
            raise ValueError("target_hw is required for aspect_letterbox")
        th, tw = target_hw
        scale = min(th / float(h_o), tw / float(w_o))
        valid_h = max(1, min(th, int(round(h_o * scale))))
        valid_w = max(1, min(tw, int(round(w_o * scale))))
        resized = np.asarray(
            Image.fromarray(rgb, mode="RGB").resize((valid_w, valid_h), resample=Image.Resampling.BILINEAR),
            dtype=np.uint8,
        )
        canvas = np.zeros((th, tw, 3), dtype=np.uint8)
        canvas[:valid_h, :valid_w, :] = resized
        return ModelLayoutPlan(
            mode=mode,
            oriented_shape=(h_o, w_o),
            valid_input_shape=(valid_h, valid_w),
            model_input_shape=(th, tw),
            scale_y=valid_h / float(h_o),
            scale_x=valid_w / float(w_o),
            pad_bottom=th - valid_h,
            pad_right=tw - valid_w,
            model_input_rgb=canvas,
        )

    raise ValueError(f"Unsupported model layout mode: {mode!r}")


def _resize_2d(arr: np.ndarray, out_hw: tuple[int, int], *, is_discrete: bool) -> np.ndarray:
    h_t, w_t = out_hw
    if arr.shape == (h_t, w_t):
        return arr.astype(np.float32, copy=True)
    resample = Image.Resampling.NEAREST if is_discrete else Image.Resampling.BILINEAR
    img = Image.fromarray(arr.astype(np.float32), mode="F")
    resized = img.resize((w_t, h_t), resample=resample)
    return np.asarray(resized, dtype=np.float32)


def map_output_to_oriented(
    raw_output: np.ndarray,
    layout: ModelLayoutPlan,
    *,
    is_discrete: bool = False,
) -> AlignedSpatialMap:
    """Strip model padding strictly before upsampling/remapping into oriented image coordinates."""
    if raw_output.ndim != 2:
        raise ValueError(f"Expected 2D raw_output, got shape {raw_output.shape}")
    native_hw = (int(raw_output.shape[0]), int(raw_output.shape[1]))
    h_o, w_o = layout.oriented_shape
    mh, mw = layout.model_input_shape
    vh, vw = layout.valid_input_shape

    # First align to valid_input_shape inside model_input_shape, cropping padded region BEFORE final resize
    if layout.mode == "direct_native":
        valid_out = raw_output if native_hw == (h_o, w_o) else _resize_2d(raw_output, (h_o, w_o), is_discrete=is_discrete)
        interp = "exact" if native_hw == (h_o, w_o) else ("nearest" if is_discrete else "bilinear")
        return AlignedSpatialMap(
            map=np.ascontiguousarray(valid_out, dtype=np.float32),
            native_output_shape=native_hw,
            aligned_shape=(h_o, w_o),
            upsampled_for_alignment=(native_hw != (h_o, w_o)),
            interpolation=interp,
        )

    # Compute valid region inside native_hw directly by proportion (or at model_input_shape when native == model_input)
    out_vh = max(1, min(native_hw[0], int(round(native_hw[0] * (vh / float(mh))))))
    out_vw = max(1, min(native_hw[1], int(round(native_hw[1] * (vw / float(mw))))))
    cropped_native = raw_output[:out_vh, :out_vw]
    interp = "exact" if (out_vh, out_vw) == (h_o, w_o) else ("nearest" if is_discrete else "bilinear")
    aligned = _resize_2d(cropped_native, (h_o, w_o), is_discrete=is_discrete)
    return AlignedSpatialMap(
        map=np.ascontiguousarray(aligned, dtype=np.float32),
        native_output_shape=native_hw,
        aligned_shape=(h_o, w_o),
        upsampled_for_alignment=(native_hw != (h_o, w_o)),
        interpolation=interp,
    )
