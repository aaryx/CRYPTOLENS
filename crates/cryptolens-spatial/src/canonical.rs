use crate::{
    CanonicalBounds, CanonicalImage, PixelFormat, PROFILE_JPEG_ZUNE_V1, PROFILE_PNG_LOSSLESS_V1,
};
use cryptolens_types::{sha256_prefixed, CryptolensError};
use image::{ImageFormat, ImageReader, Limits};
use std::io::Cursor;

fn checked_pixel_bounds(
    w: u32,
    h: u32,
    bounds: &CanonicalBounds,
) -> Result<usize, CryptolensError> {
    if w == 0 || h == 0 {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_INVALID_DIMENSIONS",
            detail: "zero image dimension rejected".into(),
        });
    }
    if w.min(h) < bounds.min_dimension_px {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_BELOW_MIN_DIMENSION",
            detail: format!(
                "image {}x{} below minimum spatial bound {}px",
                w, h, bounds.min_dimension_px
            ),
        });
    }
    let total_px =
        u64::from(w)
            .checked_mul(u64::from(h))
            .ok_or_else(|| CryptolensError::BoundsViolation {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "pixel count u64 overflow".into(),
            })?;
    if total_px > bounds.max_total_pixels {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_DECOMPRESSION_PIXEL_BOMB",
            detail: format!(
                "image {}x{} ({} px) exceeds max_total_pixels={}",
                w, h, total_px, bounds.max_total_pixels
            ),
        });
    }
    let rgba_bytes = usize::try_from(total_px)
        .ok()
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| CryptolensError::BoundsViolation {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "decoded RGBA buffer size overflows platform usize".into(),
        })?;
    if rgba_bytes > bounds.max_decoded_bytes {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_DECOMPRESSION_PIXEL_BOMB",
            detail: format!(
                "decoded RGBA8 size {} exceeds max_decoded_bytes={}",
                rgba_bytes, bounds.max_decoded_bytes
            ),
        });
    }
    Ok(rgba_bytes)
}

fn parse_tiff_orientation(tiff: &[u8]) -> Option<u8> {
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => return None,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let s = tiff.get(off..off.checked_add(2)?)?;
        Some(if le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s = tiff.get(off..off.checked_add(4)?)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };

    let ifd0 = usize::try_from(read_u32(4)?).ok()?;
    let count = usize::from(read_u16(ifd0)?).min(512);
    for i in 0..count {
        let entry = ifd0.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
        let tag = read_u16(entry)?;
        if tag == 0x0112 {
            let typ = read_u16(entry.checked_add(2)?)?;
            let cnt = read_u32(entry.checked_add(4)?)?;
            if typ == 3 && cnt == 1 {
                let val = read_u16(entry.checked_add(8)?)?;
                if (1..=8).contains(&val) {
                    return Some(val as u8);
                }
            }
        }
    }
    None
}

struct PngHeaderMeta {
    width: u32,
    height: u32,
    icc_present: bool,
    orientation: u8,
}

fn inspect_png_predecode(
    bytes: &[u8],
    bounds: &CanonicalBounds,
) -> Result<PngHeaderMeta, CryptolensError> {
    if bytes.len() < 33 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            detail: "invalid PNG signature".into(),
        });
    }
    let mut off = 8usize;
    let mut dims: Option<(u32, u32)> = None;
    let mut icc_present = false;
    let mut orientation = 1u8;
    let mut chunks = 0usize;
    let mut saw_iend = false;

    while off < bytes.len() {
        chunks = chunks.saturating_add(1);
        if chunks > 100_000 {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_CHUNKS",
                detail: "PNG chunk count exceeded ceiling".into(),
            });
        }
        let hdr_end = off.checked_add(8).ok_or(CryptolensError::MalformedMedia {
            code: "FAILED_ARITHMETIC_OVERFLOW",
            detail: "PNG chunk header overflow".into(),
        })?;
        let hdr = bytes
            .get(off..hdr_end)
            .ok_or(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated PNG chunk header".into(),
            })?;
        let clen = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let ctype = &hdr[4..8];
        if ctype != b"IDAT" && clen > 16 * 1024 * 1024 {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_METADATA_SIZE",
                detail: "PNG metadata chunk exceeds 16 MiB cap".into(),
            });
        }
        let body_start = hdr_end;
        let body_end =
            body_start
                .checked_add(clen as usize)
                .ok_or(CryptolensError::MalformedMedia {
                    code: "FAILED_ARITHMETIC_OVERFLOW",
                    detail: "PNG chunk body overflow".into(),
                })?;
        let next_off = body_end
            .checked_add(4)
            .ok_or(CryptolensError::MalformedMedia {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "PNG chunk CRC overflow".into(),
            })?;
        if next_off > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated PNG chunk payload".into(),
            });
        }
        let body = &bytes[body_start..body_end];
        if ctype == b"IHDR" {
            if body.len() < 13 || dims.is_some() {
                return Err(CryptolensError::MalformedMedia {
                    code: "FAILED_MALFORMED_HEADER",
                    detail: "invalid or duplicate PNG IHDR".into(),
                });
            }
            let w = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let h = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            checked_pixel_bounds(w, h, bounds)?;
            dims = Some((w, h));
        } else if ctype == b"acTL" {
            return Err(CryptolensError::UnsupportedFormat(
                "animated PNG (APNG acTL) is unsupported in canonical single-frame spatial profile"
                    .into(),
            ));
        } else if ctype == b"iCCP" {
            icc_present = true;
        } else if ctype == b"eXIf" {
            if let Some(ori) = parse_tiff_orientation(body) {
                orientation = ori;
            }
        } else if ctype == b"IEND" {
            saw_iend = true;
            break;
        }
        off = next_off;
    }

    if !saw_iend {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_TRUNCATED_CONTAINER",
            detail: "PNG missing IEND".into(),
        });
    }
    let (width, height) = dims.ok_or(CryptolensError::MalformedMedia {
        code: "FAILED_MALFORMED_HEADER",
        detail: "PNG missing IHDR".into(),
    })?;
    Ok(PngHeaderMeta {
        width,
        height,
        icc_present,
        orientation,
    })
}

struct JpegHeaderMeta {
    width: u32,
    height: u32,
    icc_present: bool,
    orientation: u8,
}

fn inspect_jpeg_predecode(
    bytes: &[u8],
    bounds: &CanonicalBounds,
) -> Result<JpegHeaderMeta, CryptolensError> {
    if bytes.len() < 4 || bytes[..2] != [0xFF, 0xD8] || !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            detail: "invalid JPEG SOI/EOI framing".into(),
        });
    }
    let mut off = 2usize;
    let mut markers = 0usize;
    let mut dims: Option<(u32, u32)> = None;
    let mut icc_present = false;
    let mut orientation = 1u8;

    while off < bytes.len() {
        markers = markers.saturating_add(1);
        if markers > 100_000 {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_CHUNKS",
                detail: "JPEG marker count exceeded ceiling".into(),
            });
        }
        while off < bytes.len() && bytes[off] != 0xFF {
            off += 1;
        }
        while off < bytes.len() && bytes[off] == 0xFF {
            off += 1;
        }
        if off >= bytes.len() {
            break;
        }
        let marker = bytes[off];
        off += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if off + 2 > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated JPEG segment length".into(),
            });
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[off], bytes[off + 1]]));
        if seg_len < 2 {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_MALFORMED_HEADER",
                detail: "JPEG segment length < 2".into(),
            });
        }
        let seg_end = off
            .checked_add(seg_len)
            .ok_or(CryptolensError::MalformedMedia {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "JPEG segment end overflow".into(),
            })?;
        if seg_end > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated JPEG segment payload".into(),
            });
        }
        let payload = &bytes[off + 2..seg_end];
        if marker == 0xE1 && payload.starts_with(b"Exif\0\0") {
            if let Some(ori) = parse_tiff_orientation(&payload[6..]) {
                orientation = ori;
            }
        } else if marker == 0xE2 && payload.starts_with(b"ICC_PROFILE\0") {
            icc_present = true;
        } else if matches!(
            marker,
            0xC0 | 0xC1
                | 0xC2
                | 0xC3
                | 0xC5
                | 0xC6
                | 0xC7
                | 0xC9
                | 0xCA
                | 0xCB
                | 0xCD
                | 0xCE
                | 0xCF
        ) && payload.len() >= 5
        {
            let h = u32::from(u16::from_be_bytes([payload[1], payload[2]]));
            let w = u32::from(u16::from_be_bytes([payload[3], payload[4]]));
            checked_pixel_bounds(w, h, bounds)?;
            dims = Some((w, h));
        }
        off = seg_end;
    }

    let (width, height) = dims.ok_or(CryptolensError::MalformedMedia {
        code: "FAILED_MALFORMED_HEADER",
        detail: "JPEG missing SOF dimensions".into(),
    })?;
    Ok(JpegHeaderMeta {
        width,
        height,
        icc_present,
        orientation,
    })
}

fn apply_exif_orientation(w: u32, h: u32, src: &[u8], orientation: u8) -> (u32, u32, Vec<u8>) {
    if orientation <= 1 || orientation > 8 {
        return (w, h, src.to_vec());
    }
    let wu = w as usize;
    let hu = h as usize;
    let (new_w, new_h) = if orientation >= 5 { (hu, wu) } else { (wu, hu) };
    let mut dst = vec![0u8; src.len()];
    for y in 0..hu {
        for x in 0..wu {
            let (nx, ny) = match orientation {
                2 => (wu - 1 - x, y),
                3 => (wu - 1 - x, hu - 1 - y),
                4 => (x, hu - 1 - y),
                5 => (y, x),
                6 => (hu - 1 - y, x),
                7 => (hu - 1 - y, wu - 1 - x),
                8 => (y, wu - 1 - x),
                _ => (x, y),
            };
            let s_idx = (y * wu + x) * 4;
            let d_idx = (ny * new_w + nx) * 4;
            dst[d_idx..d_idx + 4].copy_from_slice(&src[s_idx..s_idx + 4]);
        }
    }
    (new_w as u32, new_h as u32, dst)
}

/// Deterministically decodes bounded PNG or JPEG bytes into canonical non-premultiplied RGBA8 pixels
/// with EXIF Orientation baked cleanly prior to tiling (`M03-T05`).
pub fn canonicalize_image_bytes(
    bytes: &[u8],
    expected_ext: Option<&str>,
    bounds: &CanonicalBounds,
) -> Result<CanonicalImage, CryptolensError> {
    if bytes.is_empty() || bytes.len() > bounds.max_file_bytes {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_FILE_SIZE_BOUNDS",
            detail: format!(
                "file size {} outside 1..={}",
                bytes.len(),
                bounds.max_file_bytes
            ),
        });
    }

    let is_png = bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n";
    let is_jpeg = bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF;
    if !is_png && !is_jpeg {
        return Err(CryptolensError::UnsupportedFormat(
            "only single-frame PNG and JPEG are supported for spatial canonicalization".into(),
        ));
    }

    if let Some(ext) = expected_ext {
        let lower = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        let ext_ok =
            (is_png && lower == "png") || (is_jpeg && matches!(lower.as_str(), "jpg" | "jpeg"));
        if !matches!(lower.as_str(), "png" | "jpg" | "jpeg") {
            return Err(CryptolensError::UnsupportedFormat(lower));
        }
        if !ext_ok {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_EXTENSION_CONTENT_MISMATCH",
                detail: format!("extension .{lower} does not match container magic"),
            });
        }
    }

    let (hdr_w, hdr_h, icc_present, orientation, img_fmt, profile_id) = if is_png {
        let meta = inspect_png_predecode(bytes, bounds)?;
        (
            meta.width,
            meta.height,
            meta.icc_present,
            meta.orientation,
            ImageFormat::Png,
            PROFILE_PNG_LOSSLESS_V1,
        )
    } else {
        let meta = inspect_jpeg_predecode(bytes, bounds)?;
        (
            meta.width,
            meta.height,
            meta.icc_present,
            meta.orientation,
            ImageFormat::Jpeg,
            PROFILE_JPEG_ZUNE_V1,
        )
    };

    let mut reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    let mut limits = Limits::default();
    limits.max_image_width = Some(hdr_w);
    limits.max_image_height = Some(hdr_h);
    limits.max_alloc = Some(bounds.max_decoded_bytes as u64);
    reader.limits(limits);

    let decoded = reader
        .decode()
        .map_err(|e| CryptolensError::MalformedMedia {
            code: "FAILED_IMAGE_DECODE",
            detail: e.to_string(),
        })?;
    let rgba = decoded.into_rgba8();
    if rgba.width() != hdr_w || rgba.height() != hdr_h {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            detail: "decoded dimensions diverge from container header".into(),
        });
    }

    let (final_w, final_h, final_pixels) =
        apply_exif_orientation(hdr_w, hdr_h, rgba.as_raw(), orientation);
    checked_pixel_bounds(final_w, final_h, bounds)?;

    Ok(CanonicalImage {
        profile_id: profile_id.to_string(),
        width: final_w,
        height: final_h,
        pixel_format: PixelFormat::Rgba8,
        pixels: final_pixels,
        icc_present,
        exif_orientation_baked: orientation,
        input_sha256: sha256_prefixed(bytes),
    })
}
