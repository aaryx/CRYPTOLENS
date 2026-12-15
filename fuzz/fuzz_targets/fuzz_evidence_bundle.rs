#![no_main]

use cryptolens_engine::parse_and_validate_bundle_manifest_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_and_validate_bundle_manifest_bytes(data);
});
