use cryptolens_policy::validate_media_bounds;
use cryptolens_types::{sha256_prefixed, CryptolensError, PolicyConfig};
use cryptolens_video::{inspect_bmff_bytes, VideoBoundsConfig, VideoSupportStatus};
use serde::{Deserialize, Serialize};

const MAX_METADATA_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
const MAX_JUMBF_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_PNG_CHUNKS: usize = 100_000;
const MAX_JPEG_MARKERS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaFormat {
    Jpeg,
    Png,
    Mp4,
}

impl MediaFormat {
    #[must_use]
    pub const fn c2pa_format(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Mp4 => "video/mp4",
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
            Self::Mp4 => "mp4",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestedAsset {
    pub format: MediaFormat,
    pub width: u32,
    pub height: u32,
    pub byte_len: usize,
    pub asset_id: String,
    pub jumbf_bytes_seen: usize,
    pub degraded_dimension_warning: bool,
}

/// Bounded zero-allocation container inspection & SHA-256 asset hashing (`M02-T04`).
pub fn inspect_media_bytes(
    bytes: &[u8],
    expected_extension: Option<&str>,
    policy: &PolicyConfig,
) -> Result<IngestedAsset, CryptolensError> {
    policy.validate()?;

    if bytes.is_empty() || bytes.len() > policy.max_file_bytes {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_FILE_SIZE_BOUNDS",
            detail: format!(
                "file byte length {} outside bounds 1..={}",
                bytes.len(),
                policy.max_file_bytes
            ),
        });
    }

    let detected_format = if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        MediaFormat::Png
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        MediaFormat::Jpeg
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        MediaFormat::Mp4
    } else {
        if let Some(ext) = expected_extension {
            let lower = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if !matches!(lower.as_str(), "jpg" | "jpeg" | "png" | "mp4") {
                return Err(CryptolensError::UnsupportedFormat(lower));
            }
        }
        return Err(CryptolensError::UnsupportedFormat(
            "unrecognized container magic (only JPEG, PNG, and MP4 are supported)".into(),
        ));
    };

    if let Some(ext) = expected_extension {
        let lower = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        let matches_ext = match detected_format {
            MediaFormat::Jpeg => matches!(lower.as_str(), "jpg" | "jpeg"),
            MediaFormat::Png => lower == "png",
            MediaFormat::Mp4 => lower == "mp4",
        };
        if !matches!(lower.as_str(), "jpg" | "jpeg" | "png" | "mp4") {
            return Err(CryptolensError::UnsupportedFormat(lower));
        }
        if !matches_ext {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_EXTENSION_CONTENT_MISMATCH",
                detail: format!(
                    "extension .{lower} does not match {:?} magic",
                    detected_format
                ),
            });
        }
    }

    let (width, height, jumbf_bytes) = match detected_format {
        MediaFormat::Png => inspect_png_bounded(bytes, policy)?,
        MediaFormat::Jpeg => inspect_jpeg_bounded(bytes, policy)?,
        MediaFormat::Mp4 => inspect_mp4_bounded(bytes, policy)?,
    };

    let degraded = width.min(height) < policy.min_image_dimension_px;
    let asset_id = sha256_prefixed(bytes);

    Ok(IngestedAsset {
        format: detected_format,
        width,
        height,
        byte_len: bytes.len(),
        asset_id,
        jumbf_bytes_seen: jumbf_bytes,
        degraded_dimension_warning: degraded,
    })
}

fn inspect_mp4_bounded(
    bytes: &[u8],
    policy: &PolicyConfig,
) -> Result<(u32, u32, usize), CryptolensError> {
    let mut bounds = VideoBoundsConfig::default();
    bounds.max_file_bytes = policy.max_file_bytes.min(bounds.max_file_bytes);
    let meta = inspect_bmff_bytes(bytes, &bounds);
    match meta.support_status {
        VideoSupportStatus::Supported => Ok((
            meta.width.unwrap_or(0),
            meta.height.unwrap_or(0),
            usize::from(meta.has_c2pa_uuid),
        )),
        VideoSupportStatus::ResourceLimitExceeded => Err(CryptolensError::BoundsViolation {
            code: "FAILED_VIDEO_BOUNDS",
            detail: meta
                .failure_reason
                .unwrap_or_else(|| "video resource limit exceeded".into()),
        }),
        VideoSupportStatus::Malformed => Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_BMFF",
            detail: meta
                .failure_reason
                .unwrap_or_else(|| "malformed ISO-BMFF container".into()),
        }),
        VideoSupportStatus::Unsupported
        | VideoSupportStatus::PartiallyVerified
        | VideoSupportStatus::SuccessfullyVerified => Err(CryptolensError::UnsupportedFormat(
            meta.failure_reason
                .unwrap_or_else(|| "unsupported MP4 container configuration".into()),
        )),
    }
}

fn inspect_png_bounded(
    bytes: &[u8],
    policy: &PolicyConfig,
) -> Result<(u32, u32, usize), CryptolensError> {
    // 8-byte signature + 25-byte minimum IHDR chunk (4 len + 4 type + 13 data + 4 crc)
    if bytes.len() < 33 {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_TRUNCATED_CONTAINER",
            detail: "PNG stream shorter than minimum signature + IHDR".into(),
        });
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if &bytes[12..16] != b"IHDR" || ihdr_len != 13 {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_HEADER",
            detail: format!("expected IHDR(13), got len={ihdr_len}"),
        });
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

    if let Some(code) = validate_media_bounds(bytes.len(), width, height, policy) {
        if code.starts_with("FAILED_") {
            return Err(CryptolensError::BoundsViolation {
                code,
                detail: format!("PNG dimensions {width}x{height} violate policy bounds"),
            });
        }
    }

    let mut offset: usize = 8;
    let mut chunks_seen: usize = 0;
    let mut jumbf_total: usize = 0;
    let mut saw_iend = false;

    while offset < bytes.len() {
        chunks_seen = chunks_seen.saturating_add(1);
        if chunks_seen > MAX_PNG_CHUNKS {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_CHUNKS",
                detail: "PNG chunk count exceeds maximum limit".into(),
            });
        }
        let header_end = offset
            .checked_add(8)
            .ok_or_else(|| CryptolensError::MalformedMedia {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "PNG chunk offset overflow".into(),
            })?;
        if header_end > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated PNG chunk header".into(),
            });
        }
        let chunk_len = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        let chunk_type = &bytes[offset + 4..offset + 8];
        if chunk_type != b"IDAT" && chunk_len > MAX_METADATA_CHUNK_BYTES {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_METADATA_SIZE",
                detail: format!("PNG metadata chunk length {chunk_len} exceeds ceiling"),
            });
        }

        let total_chunk = (chunk_len as usize).checked_add(12).ok_or_else(|| {
            CryptolensError::MalformedMedia {
                code: "FAILED_ARITHMETIC_OVERFLOW",
                detail: "PNG chunk size overflow".into(),
            }
        })?;
        let next_offset =
            offset
                .checked_add(total_chunk)
                .ok_or_else(|| CryptolensError::MalformedMedia {
                    code: "FAILED_ARITHMETIC_OVERFLOW",
                    detail: "PNG offset overflow".into(),
                })?;
        if next_offset > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated PNG chunk body".into(),
            });
        }
        if chunk_type == b"caBX" {
            jumbf_total = jumbf_total.saturating_add(chunk_len as usize);
            if jumbf_total > MAX_JUMBF_TOTAL_BYTES {
                return Err(CryptolensError::BoundsViolation {
                    code: "FAILED_EXCESSIVE_MANIFEST_SIZE",
                    detail: "PNG caBX JUMBF payload exceeds maximum ceiling".into(),
                });
            }
        }
        offset = next_offset;
        if chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
    }

    if !saw_iend {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_TRUNCATED_CONTAINER",
            detail: "PNG missing IEND terminator chunk".into(),
        });
    }

    Ok((width, height, jumbf_total))
}

fn inspect_jpeg_bounded(
    bytes: &[u8],
    policy: &PolicyConfig,
) -> Result<(u32, u32, usize), CryptolensError> {
    if bytes.len() < 4 || !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_TRUNCATED_CONTAINER",
            detail: "JPEG stream truncated or missing EOI marker".into(),
        });
    }

    let mut offset: usize = 2;
    let mut markers_seen: usize = 0;
    let mut jumbf_total: usize = 0;
    let mut dims: Option<(u32, u32)> = None;

    while offset < bytes.len() {
        markers_seen = markers_seen.saturating_add(1);
        if markers_seen > MAX_JPEG_MARKERS {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_EXCESSIVE_CHUNKS",
                detail: "JPEG marker count exceeds limit".into(),
            });
        }

        while offset < bytes.len() && bytes[offset] != 0xFF {
            offset += 1;
        }
        while offset < bytes.len() && bytes[offset] == 0xFF {
            offset += 1;
        }
        if offset >= bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "unexpected EOF inside JPEG marker stream".into(),
            });
        }
        let marker = bytes[offset];
        offset += 1;

        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if offset + 2 > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated JPEG segment length".into(),
            });
        }
        let seg_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        if seg_len < 2 {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_MALFORMED_HEADER",
                detail: format!("invalid JPEG segment length {seg_len} < 2"),
            });
        }
        let seg_end =
            offset
                .checked_add(seg_len)
                .ok_or_else(|| CryptolensError::MalformedMedia {
                    code: "FAILED_ARITHMETIC_OVERFLOW",
                    detail: "JPEG segment offset overflow".into(),
                })?;
        if seg_end > bytes.len() {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_TRUNCATED_CONTAINER",
                detail: "truncated JPEG segment body".into(),
            });
        }

        if marker == 0xEB {
            jumbf_total = jumbf_total.saturating_add(seg_len - 2);
            if jumbf_total > MAX_JUMBF_TOTAL_BYTES {
                return Err(CryptolensError::BoundsViolation {
                    code: "FAILED_EXCESSIVE_MANIFEST_SIZE",
                    detail: "JPEG APP11 JUMBF payload exceeds maximum ceiling".into(),
                });
            }
        }

        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && dims.is_none() {
            if seg_len < 7 {
                return Err(CryptolensError::MalformedMedia {
                    code: "FAILED_MALFORMED_HEADER",
                    detail: "truncated JPEG SOF frame header".into(),
                });
            }
            let h = u32::from(u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[offset + 5], bytes[offset + 6]]));
            if let Some(code) = validate_media_bounds(bytes.len(), w, h, policy) {
                if code.starts_with("FAILED_") {
                    return Err(CryptolensError::BoundsViolation {
                        code,
                        detail: format!("JPEG dimensions {w}x{h} violate policy bounds"),
                    });
                }
            }
            dims = Some((w, h));
        }

        offset = seg_end;
    }

    let (w, h) = dims.ok_or_else(|| CryptolensError::MalformedMedia {
        code: "FAILED_MALFORMED_HEADER",
        detail: "JPEG missing SOF frame dimensions".into(),
    })?;
    Ok((w, h, jumbf_total))
}
