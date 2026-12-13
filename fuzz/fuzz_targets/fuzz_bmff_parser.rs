#![no_main]

use cryptolens_video::{extract_mp4_webcodecs_demux_index, inspect_bmff_bytes, VideoBoundsConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let bounds = VideoBoundsConfig::default();
    let _ = inspect_bmff_bytes(data, &bounds);
    let _ = extract_mp4_webcodecs_demux_index(data, &bounds);
});
