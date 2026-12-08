#![no_main]

use cryptolens_provenance::inspect_media_bytes;
use cryptolens_types::PolicyConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let policy = PolicyConfig::default();
    let _ = inspect_media_bytes(data, None, &policy);
    let _ = inspect_media_bytes(data, Some("jpg"), &policy);
    let _ = inspect_media_bytes(data, Some("png"), &policy);
});
