#![no_main]

use cryptolens_engine::parse_and_validate_model_lock_json;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_and_validate_model_lock_json(text);
    }
});
