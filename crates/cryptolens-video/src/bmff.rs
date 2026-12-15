use crate::contract::{
    VideoBoundsConfig, VideoCodecSupport, VideoMetadataRecord, VideoSupportStatus,
    VIDEO_CONTRACT_VERSION,
};
use cryptolens_types::{sha256_prefixed, CryptolensError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// ISO/IEC 14496-12 JUMBF UUID used by C2PA: D8FEC3D6-1B0E-483C-9297-5828877EC481
const C2PA_JUMBF_UUID: [u8; 16] = [
    0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
];

const MAX_KEYFRAMES_STORED: usize = 512;

fn read_u16_be(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_be(bytes: &[u8], off: usize) -> Option<i32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_be(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn fourcc_string(b: &[u8]) -> String {
    b.iter()
        .map(|&ch| {
            if ch.is_ascii_graphic() || ch == b' ' {
                ch as char
            } else {
                '?'
            }
        })
        .collect()
}

fn rotation_from_tkhd_matrix(payload: &[u8], matrix_offset: usize) -> u16 {
    let (Some(a), Some(b), Some(c), Some(d)) = (
        read_i32_be(payload, matrix_offset),
        read_i32_be(payload, matrix_offset + 4),
        read_i32_be(payload, matrix_offset + 12),
        read_i32_be(payload, matrix_offset + 16),
    ) else {
        return 0;
    };
    if a == 0 && b > 0 && c < 0 && d == 0 {
        90
    } else if a < 0 && b == 0 && c == 0 && d < 0 {
        180
    } else if a == 0 && b < 0 && c > 0 && d == 0 {
        270
    } else {
        0
    }
}

#[derive(Default)]
struct TrackAccum {
    track_id: Option<u32>,
    width: Option<u32>,
    height: Option<u32>,
    rotation_deg: u16,
    timescale: Option<u32>,
    duration_ticks: Option<u64>,
    handler_type: Option<[u8; 4]>,
    codec: VideoCodecSupport,
    codec_fourcc: Option<String>,
    has_sinf: bool,
    sample_count: u64,
    stts_total_ticks: u64,
    stts_total_samples: u64,
    stts_distinct_deltas: u32,
    keyframes: Vec<u32>,
    all_keyframes: BTreeSet<u32>,
    has_stss: bool,
    avcc_config: Option<Vec<u8>>,
    stts_runs: Vec<(u32, u32)>,
    ctts_runs: Vec<(u32, i32)>,
    stsc_entries: Vec<(u32, u32)>,
    stsz_fixed: u32,
    stsz_sizes: Vec<u32>,
    chunk_offsets: Vec<u64>,
}

#[derive(Default)]
struct BmffWalkState {
    box_count: usize,
    box_types_seen: BTreeSet<String>,
    major_brand: Option<String>,
    compatible_brands: Vec<String>,
    has_ftyp: bool,
    has_moov: bool,
    has_mdat: bool,
    is_fragmented_moof: bool,
    has_c2pa_uuid: bool,
    mvhd_timescale: Option<u32>,
    mvhd_duration: Option<u64>,
    video_tracks: Vec<TrackAccum>,
    audio_track_count: u32,
    current_track: Option<TrackAccum>,
    malformed_error: Option<String>,
    resource_limit_error: Option<String>,
}

fn is_container_box(kind: &[u8; 4]) -> bool {
    matches!(
        kind,
        b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf"
    )
}

#[allow(clippy::too_many_lines)]
fn walk_boxes(
    bytes: &[u8],
    range_start: usize,
    range_end: usize,
    depth: usize,
    bounds: &VideoBoundsConfig,
    st: &mut BmffWalkState,
) {
    if st.malformed_error.is_some() || st.resource_limit_error.is_some() {
        return;
    }
    if depth > bounds.max_box_depth {
        st.resource_limit_error = Some(format!(
            "FAILED_BMFF_NESTING_DEPTH: BMFF box nesting depth {} exceeds limit {}",
            depth, bounds.max_box_depth
        ));
        return;
    }

    let mut pos = range_start;
    while pos < range_end {
        if range_end - pos < 8 {
            st.malformed_error = Some(format!(
                "FAILED_TRUNCATED_BOX_HEADER: {} trailing bytes at offset {}",
                range_end - pos,
                pos
            ));
            return;
        }
        st.box_count = st.box_count.saturating_add(1);
        if st.box_count > bounds.max_bmff_boxes {
            st.resource_limit_error = Some(format!(
                "FAILED_BMFF_BOX_COUNT: BMFF box count exceeded limit {}",
                bounds.max_bmff_boxes
            ));
            return;
        }

        let Some(size32) = read_u32_be(bytes, pos) else {
            st.malformed_error = Some("FAILED_TRUNCATED_BOX_HEADER".into());
            return;
        };
        let Some(kind_slice) = bytes.get(pos + 4..pos + 8) else {
            st.malformed_error = Some("FAILED_TRUNCATED_BOX_HEADER".into());
            return;
        };
        let kind: [u8; 4] = [kind_slice[0], kind_slice[1], kind_slice[2], kind_slice[3]];
        let kind_str = fourcc_string(&kind);
        st.box_types_seen.insert(kind_str.clone());

        let (hdr_len, box_size_u64): (usize, u64) = match size32 {
            0 => {
                if depth > 0 {
                    st.malformed_error = Some(format!(
                        "FAILED_BMFF_ZERO_SIZE_NESTED: zero-sized nested box {kind_str} at offset {pos}"
                    ));
                    return;
                }
                (8, (range_end - pos) as u64)
            }
            1 => {
                if range_end - pos < 16 {
                    st.malformed_error = Some(format!(
                        "FAILED_TRUNCATED_EXTENDED_BOX: box {kind_str} missing 64-bit largesize"
                    ));
                    return;
                }
                let Some(large) = read_u64_be(bytes, pos + 8) else {
                    st.malformed_error = Some("FAILED_TRUNCATED_EXTENDED_BOX".into());
                    return;
                };
                if large < 16 {
                    st.malformed_error = Some(format!(
                        "FAILED_INVALID_BOX_SIZE: extended box {kind_str} largesize {large} < 16"
                    ));
                    return;
                }
                (16, large)
            }
            2..=7 => {
                st.malformed_error = Some(format!(
                    "FAILED_INVALID_BOX_SIZE: box {kind_str} has impossible size {size32}"
                ));
                return;
            }
            _ => (8, u64::from(size32)),
        };

        if box_size_u64 > bounds.max_file_bytes as u64 {
            st.resource_limit_error = Some(format!(
                "FAILED_BMFF_BOX_SIZE_LIMIT: box {kind_str} declares size {box_size_u64} > max_file_bytes {}",
                bounds.max_file_bytes
            ));
            return;
        }
        let Some(box_end_u64) = (pos as u64).checked_add(box_size_u64) else {
            st.resource_limit_error = Some(format!(
                "FAILED_BMFF_OFFSET_OVERFLOW: box {kind_str} size overflow at offset {pos}"
            ));
            return;
        };
        if box_end_u64 > range_end as u64 {
            st.malformed_error = Some(format!(
                "FAILED_TRUNCATED_BOX_PAYLOAD: box {kind_str} ends at {box_end_u64}, parent ends at {range_end}"
            ));
            return;
        }
        let box_end = box_end_u64 as usize;
        let payload_start = pos + hdr_len;
        let payload = &bytes[payload_start..box_end];

        match &kind {
            b"ftyp" => {
                if payload.len() < 8 || !payload.len().is_multiple_of(4) {
                    st.malformed_error =
                        Some("FAILED_MALFORMED_FTYP: invalid ftyp box payload length".into());
                    return;
                }
                st.has_ftyp = true;
                st.major_brand = Some(fourcc_string(&payload[0..4]));
                let (chunks, _) = payload[8..].as_chunks::<4>();
                for chunk in chunks {
                    st.compatible_brands.push(fourcc_string(chunk));
                }
            }
            b"moov" => {
                st.has_moov = true;
            }
            b"mdat" => {
                st.has_mdat = true;
            }
            b"moof" => {
                st.is_fragmented_moof = true;
            }
            b"uuid" => {
                if payload.len() >= 16 && payload[..16] == C2PA_JUMBF_UUID {
                    st.has_c2pa_uuid = true;
                }
            }
            b"mvhd" => {
                if payload.is_empty() {
                    st.malformed_error = Some("FAILED_MALFORMED_MVHD".into());
                    return;
                }
                let ver = payload[0];
                if ver == 0 && payload.len() >= 20 {
                    st.mvhd_timescale = read_u32_be(payload, 12);
                    st.mvhd_duration = read_u32_be(payload, 16).map(u64::from);
                } else if ver == 1 && payload.len() >= 32 {
                    st.mvhd_timescale = read_u32_be(payload, 20);
                    st.mvhd_duration = read_u64_be(payload, 24);
                } else {
                    st.malformed_error = Some("FAILED_MALFORMED_MVHD".into());
                    return;
                }
            }
            b"trak" => {
                st.current_track = Some(TrackAccum::default());
                walk_boxes(bytes, payload_start, box_end, depth + 1, bounds, st);
                if let Some(tr) = st.current_track.take() {
                    match tr.handler_type.as_ref() {
                        Some(b"vide") => st.video_tracks.push(tr),
                        Some(b"soun") => {
                            st.audio_track_count = st.audio_track_count.saturating_add(1)
                        }
                        _ => {}
                    }
                }
                pos = box_end;
                continue;
            }
            b"tkhd" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.is_empty() {
                        st.malformed_error = Some("FAILED_MALFORMED_TKHD".into());
                        return;
                    }
                    let ver = payload[0];
                    if ver == 0 && payload.len() >= 84 {
                        tr.track_id = read_u32_be(payload, 12);
                        tr.rotation_deg = rotation_from_tkhd_matrix(payload, 40);
                        tr.width = read_u32_be(payload, 76).map(|v| v >> 16);
                        tr.height = read_u32_be(payload, 80).map(|v| v >> 16);
                    } else if ver == 1 && payload.len() >= 96 {
                        tr.track_id = read_u32_be(payload, 20);
                        tr.rotation_deg = rotation_from_tkhd_matrix(payload, 52);
                        tr.width = read_u32_be(payload, 88).map(|v| v >> 16);
                        tr.height = read_u32_be(payload, 92).map(|v| v >> 16);
                    } else {
                        st.malformed_error = Some("FAILED_MALFORMED_TKHD".into());
                        return;
                    }
                }
            }
            b"mdhd" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.is_empty() {
                        st.malformed_error = Some("FAILED_MALFORMED_MDHD".into());
                        return;
                    }
                    let ver = payload[0];
                    if ver == 0 && payload.len() >= 20 {
                        tr.timescale = read_u32_be(payload, 12);
                        tr.duration_ticks = read_u32_be(payload, 16).map(u64::from);
                    } else if ver == 1 && payload.len() >= 32 {
                        tr.timescale = read_u32_be(payload, 20);
                        tr.duration_ticks = read_u64_be(payload, 24);
                    } else {
                        st.malformed_error = Some("FAILED_MALFORMED_MDHD".into());
                        return;
                    }
                }
            }
            b"hdlr" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 12 {
                        st.malformed_error = Some("FAILED_MALFORMED_HDLR".into());
                        return;
                    }
                    tr.handler_type = Some([payload[8], payload[9], payload[10], payload[11]]);
                }
            }
            b"sinf" => {
                if let Some(tr) = st.current_track.as_mut() {
                    tr.has_sinf = true;
                    tr.codec = VideoCodecSupport::EncryptedTrack;
                }
            }
            b"stsd" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_STSD".into());
                        return;
                    }
                    let entry_count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(entry_count) > bounds.max_sample_table_entries {
                        st.resource_limit_error = Some("FAILED_BMFF_STSD_ENTRY_LIMIT".into());
                        return;
                    }
                    if entry_count >= 1 && payload.len() >= 16 {
                        let codec_bytes = &payload[12..16];
                        let four = fourcc_string(codec_bytes);
                        tr.codec_fourcc = Some(four.clone());
                        if codec_bytes == b"encv" || codec_bytes == b"encs" {
                            tr.codec = VideoCodecSupport::EncryptedTrack;
                        } else if codec_bytes == b"avc1" || codec_bytes == b"avc3" {
                            if tr.codec != VideoCodecSupport::EncryptedTrack {
                                tr.codec = VideoCodecSupport::H264Avc;
                            }
                            if let (Some(w), Some(h)) = (
                                read_u16_be(payload, 32).map(u32::from),
                                read_u16_be(payload, 34).map(u32::from),
                            ) {
                                if tr.width.unwrap_or(0) == 0 && w > 0 {
                                    tr.width = Some(w);
                                }
                                if tr.height.unwrap_or(0) == 0 && h > 0 {
                                    tr.height = Some(h);
                                }
                            }
                            let entry_size = read_u32_be(payload, 8).unwrap_or(0) as usize;
                            let entry_end = 8usize.saturating_add(entry_size).min(payload.len());
                            let mut sub_pos = 8usize.saturating_add(86);
                            while sub_pos + 8 <= entry_end {
                                let sub_sz = read_u32_be(payload, sub_pos).unwrap_or(0) as usize;
                                if sub_sz < 8 {
                                    break;
                                }
                                let sub_end = sub_pos.saturating_add(sub_sz).min(entry_end);
                                if payload.get(sub_pos + 4..sub_pos + 8) == Some(b"avcC") {
                                    let cfg = &payload[sub_pos + 8..sub_end];
                                    if cfg.len() >= 4 && cfg.len() <= 4096 {
                                        tr.avcc_config = Some(cfg.to_vec());
                                    }
                                    break;
                                }
                                if sub_end <= sub_pos {
                                    break;
                                }
                                sub_pos = sub_end;
                            }
                        } else if tr.handler_type.as_ref() == Some(b"vide")
                            && tr.codec != VideoCodecSupport::EncryptedTrack
                        {
                            tr.codec = VideoCodecSupport::UnsupportedCodec;
                        }
                    }
                }
            }
            b"stts" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_STTS".into());
                        return;
                    }
                    let count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(count) > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(8) + 8 > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_STTS_BOUNDS".into());
                        return;
                    }
                    let mut last_delta: Option<u32> = None;
                    for idx in 0..(count as usize) {
                        let base = 8 + idx * 8;
                        let s_cnt_u32 = read_u32_be(payload, base).unwrap_or(0);
                        let s_cnt = u64::from(s_cnt_u32);
                        let s_delta = read_u32_be(payload, base + 4).unwrap_or(0);
                        if s_cnt == 0 {
                            continue;
                        }
                        tr.stts_runs.push((s_cnt_u32, s_delta));
                        if tr.stts_distinct_deltas == 0 {
                            tr.stts_distinct_deltas = 1;
                            last_delta = Some(s_delta);
                        } else if last_delta != Some(s_delta) {
                            tr.stts_distinct_deltas = tr.stts_distinct_deltas.saturating_add(1);
                        }
                        let Some(delta_prod) = s_cnt.checked_mul(u64::from(s_delta)) else {
                            st.resource_limit_error =
                                Some("FAILED_BMFF_STTS_DURATION_OVERFLOW".into());
                            return;
                        };
                        tr.stts_total_samples = tr.stts_total_samples.saturating_add(s_cnt);
                        tr.stts_total_ticks = tr.stts_total_ticks.saturating_add(delta_prod);
                    }
                }
            }
            b"stsz" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 12 {
                        st.malformed_error = Some("FAILED_MALFORMED_STSZ".into());
                        return;
                    }
                    let sample_size = read_u32_be(payload, 4).unwrap_or(0);
                    let s_count = u64::from(read_u32_be(payload, 8).unwrap_or(0));
                    if s_count > bounds.max_sample_table_entries {
                        st.resource_limit_error = Some(format!(
                            "FAILED_BMFF_SAMPLE_COUNT_LIMIT: stsz declared {} samples > limit {}",
                            s_count, bounds.max_sample_table_entries
                        ));
                        return;
                    }
                    if sample_size == 0
                        && (s_count as usize).saturating_mul(4).saturating_add(12) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_STSZ_TABLE".into());
                        return;
                    }
                    tr.sample_count = s_count;
                    tr.stsz_fixed = sample_size;
                    if sample_size > 0 {
                        let Some(declared_total) = u64::from(sample_size).checked_mul(s_count)
                        else {
                            st.resource_limit_error = Some(
                                "FAILED_BMFF_STSZ_OVERFLOW: sample_size * count overflowed u64"
                                    .into(),
                            );
                            return;
                        };
                        if declared_total > bounds.max_file_bytes as u64 {
                            st.resource_limit_error = Some(format!(
                                "FAILED_BMFF_STSZ_DECLARED_TOTAL: fixed total {declared_total} exceeds max_file_bytes {}",
                                bounds.max_file_bytes
                            ));
                            return;
                        }
                    } else {
                        let mut sizes = Vec::with_capacity(s_count as usize);
                        let mut declared_total: u64 = 0;
                        for i in 0..(s_count as usize) {
                            let s = read_u32_be(payload, 12 + i * 4).unwrap_or(0);
                            declared_total = declared_total.saturating_add(u64::from(s));
                            sizes.push(s);
                        }
                        if declared_total > bounds.max_file_bytes as u64 {
                            st.resource_limit_error = Some(format!(
                                "FAILED_BMFF_STSZ_DECLARED_TOTAL: variable total {declared_total} exceeds max_file_bytes {}",
                                bounds.max_file_bytes
                            ));
                            return;
                        }
                        tr.stsz_sizes = sizes;
                    }
                }
            }
            b"ctts" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_CTTS".into());
                        return;
                    }
                    let ver = payload[0];
                    let count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(count) > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(8).saturating_add(8) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_CTTS_BOUNDS".into());
                        return;
                    }
                    for i in 0..(count as usize) {
                        let base = 8 + i * 8;
                        let s_cnt = read_u32_be(payload, base).unwrap_or(0);
                        let offset = if ver == 0 {
                            let raw = read_u32_be(payload, base + 4).unwrap_or(0);
                            i32::try_from(raw).unwrap_or(i32::MAX)
                        } else {
                            read_i32_be(payload, base + 4).unwrap_or(0)
                        };
                        if s_cnt > 0 {
                            tr.ctts_runs.push((s_cnt, offset));
                        }
                    }
                }
            }
            b"stsc" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_STSC".into());
                        return;
                    }
                    let count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(count) > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(12).saturating_add(8) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_STSC_BOUNDS".into());
                        return;
                    }
                    let mut prev_first_chunk: u32 = 0;
                    for i in 0..(count as usize) {
                        let base = 8 + i * 12;
                        let first_chunk = read_u32_be(payload, base).unwrap_or(0);
                        let samples_per_chunk = read_u32_be(payload, base + 4).unwrap_or(0);
                        if first_chunk < 1
                            || samples_per_chunk < 1
                            || first_chunk <= prev_first_chunk
                        {
                            st.malformed_error = Some("FAILED_MALFORMED_STSC_ORDER_OR_ZERO".into());
                            return;
                        }
                        prev_first_chunk = first_chunk;
                        tr.stsc_entries.push((first_chunk, samples_per_chunk));
                    }
                }
            }
            b"stco" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_STCO".into());
                        return;
                    }
                    let count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(count) > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(4).saturating_add(8) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_STCO_BOUNDS".into());
                        return;
                    }
                    for i in 0..(count as usize) {
                        if let Some(off) = read_u32_be(payload, 8 + i * 4) {
                            tr.chunk_offsets.push(u64::from(off));
                        }
                    }
                }
            }
            b"co64" => {
                if let Some(tr) = st.current_track.as_mut() {
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_CO64".into());
                        return;
                    }
                    let count = read_u32_be(payload, 4).unwrap_or(0);
                    if u64::from(count) > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(8).saturating_add(8) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_CO64_BOUNDS".into());
                        return;
                    }
                    for i in 0..(count as usize) {
                        if let Some(off) = read_u64_be(payload, 8 + i * 8) {
                            tr.chunk_offsets.push(off);
                        }
                    }
                }
            }
            b"stss" => {
                if let Some(tr) = st.current_track.as_mut() {
                    tr.has_stss = true;
                    if payload.len() < 8 {
                        st.malformed_error = Some("FAILED_MALFORMED_STSS".into());
                        return;
                    }
                    let count = u64::from(read_u32_be(payload, 4).unwrap_or(0));
                    if count > bounds.max_sample_table_entries
                        || (count as usize).saturating_mul(4).saturating_add(8) > payload.len()
                    {
                        st.malformed_error = Some("FAILED_MALFORMED_STSS_BOUNDS".into());
                        return;
                    }
                    for i in 0..(count as usize) {
                        if let Some(one_based) = read_u32_be(payload, 8 + i * 4) {
                            if one_based >= 1 {
                                let idx0 = one_based - 1;
                                tr.all_keyframes.insert(idx0);
                                if i < MAX_KEYFRAMES_STORED {
                                    tr.keyframes.push(idx0);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        if is_container_box(&kind) {
            walk_boxes(bytes, payload_start, box_end, depth + 1, bounds, st);
        }
        pos = box_end;
    }
}

/// Bounded WebCodecs-ready MP4 sample index entry extracted from `stsd`/`stts`/`ctts`/`stsc`/`stsz`/`stco`/`stss`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4WebCodecsSample {
    pub sample_index: u32,
    pub byte_offset: u64,
    pub byte_size: u32,
    pub pts_us: u64,
    pub duration_us: u64,
    pub is_keyframe: bool,
}

/// Pure-Rust bounded H.264/AVC MP4 demux index for WebCodecs `VideoDecoder` in isolated browser workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4WebCodecsIndex {
    pub contract_version: String,
    pub asset_id: String,
    pub codec_string: String,
    pub avcc_description_hex: String,
    pub width: u32,
    pub height: u32,
    pub timescale: u32,
    pub rotation_deg: u16,
    pub total_samples: u32,
    pub keyframe_indices: Vec<u32>,
    pub samples: Vec<Mp4WebCodecsSample>,
}

fn inspect_bmff_internal(
    bytes: &[u8],
    bounds: &VideoBoundsConfig,
) -> (VideoMetadataRecord, Option<TrackAccum>) {
    let asset_id = sha256_prefixed(bytes);
    let mut limitations = vec![
        "BMFF container parsing establishes structural metadata only, never cryptographic provenance or visual truthfulness.".to_string(),
    ];

    if bytes.is_empty() || bytes.len() > bounds.max_file_bytes {
        let rec = VideoMetadataRecord {
            contract_version: VIDEO_CONTRACT_VERSION.into(),
            support_status: VideoSupportStatus::ResourceLimitExceeded,
            container_brand: None,
            compatible_brands: Vec::new(),
            byte_len: bytes.len(),
            asset_id,
            duration_secs: None,
            timescale: None,
            width: None,
            height: None,
            rotation_deg: 0,
            codec: VideoCodecSupport::Unknown,
            codec_fourcc: None,
            nominal_fps: None,
            is_vfr: false,
            is_fragmented_moof: false,
            has_c2pa_uuid: false,
            has_encrypted_sinf: false,
            video_track_id: None,
            video_track_count: 0,
            audio_track_count: 0,
            sample_count: 0,
            keyframe_indices: Vec::new(),
            box_count: 0,
            box_types_seen: Vec::new(),
            provenance_parsed_successfully: false,
            limitations,
            failure_reason: Some(format!(
                "FAILED_VIDEO_FILE_SIZE_BOUNDS: {} bytes outside 1..={}",
                bytes.len(),
                bounds.max_file_bytes
            )),
        };
        return (rec, None);
    }

    let mut st = BmffWalkState::default();
    walk_boxes(bytes, 0, bytes.len(), 0, bounds, &mut st);

    let box_types_seen: Vec<String> = st.box_types_seen.into_iter().collect();
    let vcount = st.video_tracks.len() as u32;
    let primary_ref = st.video_tracks.first();

    let mut status = VideoSupportStatus::Supported;
    let mut failure_reason = None;

    if let Some(err) = st.resource_limit_error {
        status = VideoSupportStatus::ResourceLimitExceeded;
        failure_reason = Some(err);
    } else if let Some(err) = st.malformed_error {
        status = VideoSupportStatus::Malformed;
        failure_reason = Some(err);
    } else if !st.has_ftyp || !st.has_moov || !st.has_mdat {
        status = VideoSupportStatus::Malformed;
        failure_reason = Some(format!(
            "FAILED_MISSING_REQUIRED_BMFF_BOXES: ftyp={} moov={} mdat={}",
            st.has_ftyp, st.has_moov, st.has_mdat
        ));
    }

    let brand_ok = matches!(
        st.major_brand.as_deref(),
        Some("isom" | "mp41" | "mp42" | "avc1" | "iso2" | "iso5" | "iso6")
    ) || st
        .compatible_brands
        .iter()
        .any(|b| matches!(b.as_str(), "isom" | "mp41" | "mp42" | "avc1"));

    let duration_secs = primary_ref
        .and_then(|tr| match (tr.duration_ticks, tr.timescale) {
            (Some(d), Some(ts)) if ts > 0 => Some(d as f64 / f64::from(ts)),
            _ => match (tr.stts_total_ticks, tr.timescale) {
                (t, Some(ts)) if t > 0 && ts > 0 => Some(t as f64 / f64::from(ts)),
                _ => None,
            },
        })
        .or_else(|| match (st.mvhd_duration, st.mvhd_timescale) {
            (Some(d), Some(ts)) if ts > 0 => Some(d as f64 / f64::from(ts)),
            _ => None,
        });

    let nominal_fps = primary_ref.and_then(|tr| {
        match (tr.timescale, tr.stts_total_samples, tr.stts_total_ticks) {
            (Some(ts), sc, ticks) if ts > 0 && sc > 0 && ticks > 0 => {
                Some((sc as f64) * f64::from(ts) / (ticks as f64))
            }
            _ => None,
        }
    });

    let width = primary_ref.and_then(|tr| tr.width);
    let height = primary_ref.and_then(|tr| tr.height);
    let codec = primary_ref.map_or(VideoCodecSupport::Unknown, |tr| tr.codec);
    let has_encrypted =
        primary_ref.is_some_and(|tr| tr.has_sinf) || codec == VideoCodecSupport::EncryptedTrack;

    if status == VideoSupportStatus::Supported {
        if st.is_fragmented_moof && !bounds.allow_fragmented_mp4 {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some(
                "UNSUPPORTED_FRAGMENTED_MP4: moof fragments require separate streaming evaluation"
                    .into(),
            );
            limitations.push("Fragmented MP4 (fMP4 / moof) detected and excluded from standard monolithic MP4 contract.".into());
        } else if !brand_ok {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some(format!(
                "UNSUPPORTED_BMFF_BRAND: major_brand={:?} is not ISO MP4",
                st.major_brand
            ));
        } else if vcount == 0 {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some("UNSUPPORTED_NO_VIDEO_TRACK".into());
        } else if vcount > 1 {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some(format!(
                "UNSUPPORTED_MULTI_VIDEO_TRACKS: {vcount} video tracks present (v1 contract supports single primary video track)"
            ));
        } else if has_encrypted {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some("UNSUPPORTED_ENCRYPTED_VIDEO_TRACK".into());
        } else if codec != VideoCodecSupport::H264Avc {
            status = VideoSupportStatus::Unsupported;
            failure_reason = Some(format!(
                "UNSUPPORTED_VIDEO_CODEC: fourcc={:?} (v1 supports H.264/AVC only)",
                primary_ref.and_then(|tr| tr.codec_fourcc.as_deref())
            ));
        }
    }

    if status == VideoSupportStatus::Supported {
        if let (Some(w), Some(h)) = (width, height) {
            let pixels = u64::from(w).saturating_mul(u64::from(h));
            if w == 0
                || h == 0
                || w > bounds.max_width
                || h > bounds.max_height
                || pixels > bounds.max_total_pixels_per_frame
            {
                status = VideoSupportStatus::ResourceLimitExceeded;
                failure_reason = Some(format!(
                    "FAILED_VIDEO_DIMENSION_BOUNDS: {w}x{h} ({pixels} px) exceeds contract bounds"
                ));
            }
        } else {
            status = VideoSupportStatus::Malformed;
            failure_reason = Some("FAILED_MISSING_VIDEO_DIMENSIONS".into());
        }
    }

    if status == VideoSupportStatus::Supported {
        if let Some(dur) = duration_secs {
            if !dur.is_finite() || dur <= 0.0 || dur > bounds.max_duration_secs {
                status = VideoSupportStatus::ResourceLimitExceeded;
                failure_reason = Some(format!(
                    "FAILED_VIDEO_DURATION_BOUNDS: duration={dur:.3}s exceeds limit {}s",
                    bounds.max_duration_secs
                ));
            }
        }
    }

    if st.audio_track_count > 0 {
        limitations.push(format!(
            "Audio tracks present (count={}); Mission 09 v1 evaluates visual track independently and makes zero audio authenticity claims.",
            st.audio_track_count
        ));
    }
    if primary_ref.is_some_and(|tr| tr.stts_distinct_deltas > 1) {
        limitations.push("Variable frame rate (VFR) timestamps detected via stts deltas.".into());
    }

    let primary_owned = st.video_tracks.into_iter().next();
    let rec = VideoMetadataRecord {
        contract_version: VIDEO_CONTRACT_VERSION.into(),
        support_status: status,
        container_brand: st.major_brand,
        compatible_brands: st.compatible_brands,
        byte_len: bytes.len(),
        asset_id,
        duration_secs: duration_secs.map(|d| (d * 1_000_000.0).round() / 1_000_000.0),
        timescale: primary_owned
            .as_ref()
            .and_then(|tr| tr.timescale)
            .or(st.mvhd_timescale),
        width,
        height,
        rotation_deg: primary_owned.as_ref().map_or(0, |tr| tr.rotation_deg),
        codec,
        codec_fourcc: primary_owned
            .as_ref()
            .and_then(|tr| tr.codec_fourcc.clone()),
        nominal_fps: nominal_fps.map(|f| (f * 1_000.0).round() / 1_000.0),
        is_vfr: primary_owned
            .as_ref()
            .is_some_and(|tr| tr.stts_distinct_deltas > 1),
        is_fragmented_moof: st.is_fragmented_moof,
        has_c2pa_uuid: st.has_c2pa_uuid,
        has_encrypted_sinf: has_encrypted,
        video_track_id: primary_owned.as_ref().and_then(|tr| tr.track_id),
        video_track_count: vcount,
        audio_track_count: st.audio_track_count,
        sample_count: primary_owned.as_ref().map_or(0, |tr| tr.sample_count),
        keyframe_indices: primary_owned
            .as_ref()
            .map_or_else(Vec::new, |tr| tr.keyframes.clone()),
        box_count: st.box_count,
        box_types_seen,
        provenance_parsed_successfully: false,
        limitations,
        failure_reason,
    };
    (rec, primary_owned)
}

/// Bounded pure-Rust ISO Base Media File Format (MP4) inspector (`M09-T03`, `M09-T04`).
/// Never treats successful BMFF structure inspection as cryptographic provenance verification.
#[must_use]
pub fn inspect_bmff_bytes(bytes: &[u8], bounds: &VideoBoundsConfig) -> VideoMetadataRecord {
    inspect_bmff_internal(bytes, bounds).0
}

fn build_run_expanded_u32(
    runs: &[(u32, u32)],
    max_entries: usize,
) -> Result<Vec<u32>, CryptolensError> {
    let mut out = Vec::new();
    for &(cnt, val) in runs {
        let take = cnt as usize;
        if out.len().saturating_add(take) > max_entries {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_BMFF_SAMPLE_TABLE_EXPANSION",
                detail: format!("expanded sample table exceeds bound {max_entries}"),
            });
        }
        out.resize(out.len() + take, val);
    }
    Ok(out)
}

fn build_run_expanded_i32(
    runs: &[(u32, i32)],
    max_entries: usize,
) -> Result<Vec<i32>, CryptolensError> {
    let mut out = Vec::new();
    for &(cnt, val) in runs {
        let take = cnt as usize;
        if out.len().saturating_add(take) > max_entries {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_BMFF_CTTS_EXPANSION",
                detail: format!("expanded ctts table exceeds bound {max_entries}"),
            });
        }
        out.resize(out.len() + take, val);
    }
    Ok(out)
}

/// Extract bounded H.264/AVC `avcC` extradata and sample byte ranges (`mdat` offsets + PTS/duration)
/// so an isolated browser WebCodecs worker can feed encoded chunks into `VideoDecoder` safely.
#[allow(clippy::too_many_lines)]
pub fn extract_mp4_webcodecs_demux_index(
    bytes: &[u8],
    bounds: &VideoBoundsConfig,
) -> Result<Mp4WebCodecsIndex, CryptolensError> {
    let (record, primary_opt) = inspect_bmff_internal(bytes, bounds);
    match record.support_status {
        VideoSupportStatus::Supported
        | VideoSupportStatus::PartiallyVerified
        | VideoSupportStatus::SuccessfullyVerified => {}
        VideoSupportStatus::ResourceLimitExceeded => {
            return Err(CryptolensError::BoundsViolation {
                code: "FAILED_VIDEO_CONTRACT_BOUNDS",
                detail: record
                    .failure_reason
                    .unwrap_or_else(|| "video resource limit exceeded".into()),
            });
        }
        VideoSupportStatus::Malformed => {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_VIDEO_MALFORMED_BMFF",
                detail: record
                    .failure_reason
                    .unwrap_or_else(|| "malformed MP4 container".into()),
            });
        }
        VideoSupportStatus::Unsupported => {
            return Err(CryptolensError::UnsupportedFormat(
                record
                    .failure_reason
                    .unwrap_or_else(|| "unsupported MP4 format or codec".into()),
            ));
        }
    }

    let tr = primary_opt.ok_or_else(|| CryptolensError::MalformedMedia {
        code: "FAILED_MISSING_VIDEO_TRACK",
        detail: "primary video track missing after BMFF validation".into(),
    })?;
    let avcc = tr
        .avcc_config
        .as_deref()
        .ok_or_else(|| CryptolensError::MalformedMedia {
            code: "FAILED_MISSING_AVCC_BOX",
            detail: "H.264 sample entry lacks avcC decoder configuration record".into(),
        })?;
    let codec_string = format!("avc1.{:02x}{:02x}{:02x}", avcc[1], avcc[2], avcc[3]);
    let timescale = tr.timescale.or(record.timescale).unwrap_or(0);
    if timescale == 0 {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_ZERO_TIMESCALE",
            detail: "video track timescale is zero".into(),
        });
    }
    let width = record.width.unwrap_or(0);
    let height = record.height.unwrap_or(0);
    let total_samples_u64 = tr.sample_count;
    if total_samples_u64 == 0 || total_samples_u64 > bounds.max_sample_table_entries {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_BMFF_SAMPLE_COUNT",
            detail: format!("sample count {total_samples_u64} out of bounded range"),
        });
    }
    let total_samples = total_samples_u64 as usize;

    let deltas = build_run_expanded_u32(&tr.stts_runs, bounds.max_sample_table_entries as usize)?;
    let cts_offsets = if tr.ctts_runs.is_empty() {
        Vec::new()
    } else {
        build_run_expanded_i32(&tr.ctts_runs, bounds.max_sample_table_entries as usize)?
    };

    if tr
        .stsc_entries
        .first()
        .is_some_and(|&(first, _)| first != 1)
    {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_MALFORMED_STSC_START",
            detail: "stsc table must begin at chunk 1".into(),
        });
    }

    // Map each sample index 0..total_samples to chunk offset + byte size
    let mut chunk_iter = tr.chunk_offsets.iter().enumerate();
    let mut sample_offsets = Vec::with_capacity(total_samples);
    let mut sample_sizes = Vec::with_capacity(total_samples);
    let chunk_count = tr.chunk_offsets.len();
    let mut stsc_idx = 0usize;

    for (chunk_idx0, &chunk_off) in &mut chunk_iter {
        if sample_offsets.len() >= total_samples {
            break;
        }
        let chunk_num1 = (chunk_idx0 + 1) as u32;
        while stsc_idx + 1 < tr.stsc_entries.len() && tr.stsc_entries[stsc_idx + 1].0 <= chunk_num1
        {
            stsc_idx += 1;
        }
        let samples_in_chunk = tr.stsc_entries.get(stsc_idx).map_or(0, |e| e.1) as usize;
        if samples_in_chunk == 0 {
            return Err(CryptolensError::MalformedMedia {
                code: "FAILED_MALFORMED_STSC_MAPPING",
                detail: format!("zero samples mapped to chunk {chunk_num1} of {chunk_count}"),
            });
        }
        let mut cursor = chunk_off;
        for _ in 0..samples_in_chunk {
            let s_idx = sample_offsets.len();
            if s_idx >= total_samples {
                break;
            }
            let sz = if tr.stsz_fixed > 0 {
                tr.stsz_fixed
            } else {
                *tr.stsz_sizes
                    .get(s_idx)
                    .ok_or_else(|| CryptolensError::MalformedMedia {
                        code: "FAILED_STSZ_SHORT",
                        detail: format!("stsz missing size at sample {s_idx}"),
                    })?
            };
            let end_off = cursor.checked_add(u64::from(sz)).ok_or_else(|| {
                CryptolensError::BoundsViolation {
                    code: "FAILED_SAMPLE_OFFSET_OVERFLOW",
                    detail: "chunk cursor + sample size overflowed u64".into(),
                }
            })?;
            if end_off > bytes.len() as u64 {
                return Err(CryptolensError::MalformedMedia {
                    code: "FAILED_SAMPLE_OUT_OF_FILE_BOUNDS",
                    detail: format!(
                        "sample {s_idx} end {end_off} exceeds byte length {}",
                        bytes.len()
                    ),
                });
            }
            sample_offsets.push(cursor);
            sample_sizes.push(sz);
            cursor = end_off;
        }
    }

    if sample_offsets.len() != total_samples {
        return Err(CryptolensError::MalformedMedia {
            code: "FAILED_SAMPLE_CHUNK_MISMATCH",
            detail: format!(
                "mapped {} chunk samples vs declared sample_count {}",
                sample_offsets.len(),
                total_samples
            ),
        });
    }

    let mut dts_ticks: i128 = 0;
    let mut samples = Vec::with_capacity(total_samples);
    for idx in 0..total_samples {
        let delta = i128::from(deltas.get(idx).copied().unwrap_or(1));
        let cts = i128::from(cts_offsets.get(idx).copied().unwrap_or(0));
        let pts_ticks = (dts_ticks + cts).max(0);
        let pts_us =
            u64::try_from((pts_ticks * 1_000_000) / i128::from(timescale)).unwrap_or(u64::MAX);
        let dur_us = u64::try_from((delta * 1_000_000) / i128::from(timescale)).unwrap_or(0);
        let idx_u32 = idx as u32;
        let is_keyframe = if tr.has_stss {
            tr.all_keyframes.contains(&idx_u32)
        } else {
            true
        };
        samples.push(Mp4WebCodecsSample {
            sample_index: idx_u32,
            byte_offset: sample_offsets[idx],
            byte_size: sample_sizes[idx],
            pts_us,
            duration_us: dur_us,
            is_keyframe,
        });
        dts_ticks = dts_ticks.saturating_add(delta);
    }

    let keyframe_indices = tr.all_keyframes.into_iter().collect();
    Ok(Mp4WebCodecsIndex {
        contract_version: VIDEO_CONTRACT_VERSION.into(),
        asset_id: record.asset_id,
        codec_string,
        avcc_description_hex: hex::encode(avcc),
        width,
        height,
        timescale,
        rotation_deg: record.rotation_deg,
        total_samples: total_samples as u32,
        keyframe_indices,
        samples,
    })
}
