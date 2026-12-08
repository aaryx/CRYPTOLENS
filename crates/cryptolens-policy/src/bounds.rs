use cryptolens_types::PolicyConfig;

/// Bounded pre-decode admission using checked `u64` arithmetic (safe on 32-bit `wasm32`).
#[must_use]
pub fn validate_media_bounds(
    file_bytes: usize,
    width: u32,
    height: u32,
    policy: &PolicyConfig,
) -> Option<&'static str> {
    if file_bytes == 0 || file_bytes > policy.max_file_bytes {
        return Some("FAILED_FILE_SIZE_BOUNDS");
    }
    if width == 0 || height == 0 {
        return Some("FAILED_INVALID_DIMENSIONS");
    }
    let total_pixels = u64::from(width).saturating_mul(u64::from(height));
    if total_pixels > policy.max_total_pixels {
        return Some("FAILED_DECOMPRESSION_PIXEL_BOMB");
    }
    if width.min(height) < policy.min_image_dimension_px {
        return Some("DEGRADED_BELOW_MIN_DIMENSION");
    }
    None
}
