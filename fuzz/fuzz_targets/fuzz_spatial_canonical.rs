#![no_main]

use cryptolens_spatial::{build_commitment, canonicalize_image_bytes, CanonicalBounds};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let bounds = CanonicalBounds::default();
    if let Ok(canon) = canonicalize_image_bytes(data, None, &bounds) {
        let _ = build_commitment(&canon, &canon.input_sha256, 32, 32);
    }
});
