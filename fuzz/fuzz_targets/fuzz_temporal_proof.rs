#![no_main]

use cryptolens_video::{verify_temporal_commitment, TemporalSequenceBundle};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    if let Ok(bundle) = serde_json::from_slice::<TemporalSequenceBundle>(data) {
        let _ = verify_temporal_commitment(&[], &bundle);
        let _ = verify_temporal_commitment(&bundle.expected_frames, &bundle);
    }
});
