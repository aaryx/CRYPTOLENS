#![no_main]

use cryptolens_spatial::{
    verify_spatial_proof, CanonicalImage, PixelFormat, SpatialProofBundle, PROFILE_PNG_LOSSLESS_V1,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = serde_json::from_slice::<SpatialProofBundle>(data) {
        let cand = CanonicalImage {
            profile_id: PROFILE_PNG_LOSSLESS_V1.to_string(),
            width: 32,
            height: 32,
            pixel_format: PixelFormat::Rgba8,
            pixels: vec![42u8; 32 * 32 * 4],
            icc_present: false,
            exif_orientation_baked: 1,
            input_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
        };
        let _ = verify_spatial_proof(&cand, &bundle);
    }
});
