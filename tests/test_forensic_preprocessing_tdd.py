"""TDD tests for M05-T07 forensic preprocessing and coordinate alignment."""

from __future__ import annotations

import io
import numpy as np
from PIL import Image, ExifTags
import pytest

from cryptolens_ref.forensics.preprocessing import (
    ForensicPreprocessError,
    ForensicResourceError,
    PreprocessLimits,
    canonicalize_for_forensics,
    invert_exif_transform,
    map_output_to_oriented,
    prepare_model_layout,
)


def _encode_jpeg_with_exif_orientation(arr: np.ndarray, orientation: int) -> bytes:
    img = Image.fromarray(arr, mode="RGB")
    exif = Image.Exif()
    exif[0x0112] = orientation
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=98, exif=exif)
    return buf.getvalue()


def test_exif_orientations_1_through_8_roundtrip_coordinate_alignment():
    # Asymmetric rectangular image (h=40, w=60) with unique corner marker at sensor (y=2..8, x=3..11)
    sensor_rgb = np.zeros((40, 60, 3), dtype=np.uint8)
    sensor_rgb[2:8, 3:11] = [255, 0, 0]
    sensor_rgb[30:38, 45:57] = [0, 255, 0]

    for orientation in range(1, 9):
        raw_bytes = _encode_jpeg_with_exif_orientation(sensor_rgb, orientation)
        canon = canonicalize_for_forensics(raw_bytes)
        assert canon.exif_orientation == orientation
        assert canon.raw_shape == (40, 60)
        if orientation in (5, 6, 7, 8):
            assert canon.oriented_shape == (60, 40)
        else:
            assert canon.oriented_shape == (40, 60)

        # Simulated heatmap highlighted wherever the red marker landed in oriented RGB
        red_mask_oriented = (canon.oriented_rgb[:, :, 0] > 180).astype(np.float32)
        assert red_mask_oriented.sum() > 0

        # Inverse transform recovers exact original sensor marker coordinates
        recovered_sensor = invert_exif_transform(red_mask_oriented, orientation)
        assert recovered_sensor.shape == (40, 60)
        # Check center of red patch (y=5, x=7) is highlighted and green patch (y=34, x=50) is near 0
        assert recovered_sensor[5, 7] > 0.8
        assert recovered_sensor[34, 50] < 0.2


def test_direct_multiple_pad_strips_padding_exactly():
    rgb = np.zeros((37, 53, 3), dtype=np.uint8)
    rgb[5:15, 10:25] = [200, 100, 50]
    canon_buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(canon_buf, format="PNG")
    canon = canonicalize_for_forensics(canon_buf.getvalue())
    layout = prepare_model_layout(canon, mode="direct_multiple_pad", align=32)
    assert layout.model_input_shape == (64, 64)
    assert layout.valid_input_shape == (37, 53)

    # Output heatmap at 64x64 with signal in top-left and fake border noise inside padded region
    fake_out = np.zeros((64, 64), dtype=np.float32)
    fake_out[10, 20] = 0.9
    fake_out[50, 60] = 1.0  # In padded strip: must NOT appear after inverse mapping!

    mapped = map_output_to_oriented(fake_out, layout, is_discrete=False)
    assert mapped.map.shape == (37, 53)
    assert mapped.native_output_shape == (64, 64)
    assert mapped.upsampled_for_alignment is True
    assert mapped.map[10, 20] == pytest.approx(0.9, abs=1e-5)
    assert float(mapped.map.max()) <= 0.91


def test_aspect_letterbox_strips_padding_without_border_bleed():
    rgb = np.zeros((100, 200, 3), dtype=np.uint8)
    rgb[:, :] = 128
    buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())

    layout = prepare_model_layout(canon, mode="aspect_letterbox", target_hw=(256, 256))
    # 100x200 scaled by 256/200=1.28 -> valid=(128, 256)
    assert layout.valid_input_shape == (128, 256)
    assert layout.model_input_shape == (256, 256)

    # Put 1.0 inside padded bottom rows (>= 128) and 0.25 across valid top rows (< 128)
    raw_out = np.zeros((64, 64), dtype=np.float32)
    raw_out[:32, :] = 0.25
    raw_out[32:, :] = 1.0

    mapped = map_output_to_oriented(raw_out, layout, is_discrete=False)
    assert mapped.map.shape == (100, 200)
    # Bottom valid row must remain ~0.25 without picking up padded bottom 1.0
    assert float(mapped.map[-1, :].max()) < 0.35


def test_rgba_alpha_flattening_flagged_and_oversized_rejected():
    rgba = np.zeros((32, 32, 4), dtype=np.uint8)
    rgba[:16, :, :] = [200, 20, 20, 255]
    rgba[16:, :, :] = [20, 200, 20, 0]  # fully transparent bottom half
    buf = io.BytesIO()
    Image.fromarray(rgba, mode="RGBA").save(buf, format="PNG")
    canon = canonicalize_for_forensics(buf.getvalue())
    assert canon.had_alpha is True
    assert canon.has_fully_transparent_pixels is True
    assert canon.oriented_rgb.shape == (32, 32, 3)

    # Resource bounds fail cleanly
    limits = PreprocessLimits(max_pixels=500)
    with pytest.raises(ForensicResourceError) as exc_info:
        canonicalize_for_forensics(buf.getvalue(), limits=limits)
    assert exc_info.value.code == "FORENSIC_LIMIT_MAX_PIXELS"


def test_multiframe_and_corrupt_bytes_fail_cleanly():
    f1 = Image.fromarray(np.zeros((16, 16, 3), dtype=np.uint8))
    f2 = Image.fromarray(np.ones((16, 16, 3), dtype=np.uint8) * 100)
    gif_buf = io.BytesIO()
    f1.save(gif_buf, format="GIF", save_all=True, append_images=[f2])
    with pytest.raises(ForensicPreprocessError) as exc_info:
        canonicalize_for_forensics(gif_buf.getvalue())
    assert exc_info.value.code == "UNSUPPORTED_MULTIFRAME"

    with pytest.raises(ForensicPreprocessError) as exc2:
        canonicalize_for_forensics(b"not an image")
    assert exc2.value.code == "FORENSIC_DECODE_FAILED"
