use cryptolens_types::sha256_prefixed;
use cryptolens_video::{
    build_temporal_commitment, extract_mp4_webcodecs_demux_index, inspect_bmff_bytes,
    verify_temporal_commitment, TemporalFrameDigest, VideoBoundsConfig, VideoCodecSupport,
    VideoSupportStatus,
};
use proptest::prelude::*;

fn wrap_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

struct SynthMp4Opts<'a> {
    major: &'a [u8; 4],
    codec: &'a [u8; 4],
    width: u32,
    height: u32,
    timescale: u32,
    duration_ticks: u32,
    rotation: u16,
    sample_count: u32,
    include_moof: bool,
    include_sinf: bool,
    extra_video_track: bool,
}

fn build_synthetic_mp4(o: &SynthMp4Opts<'_>) -> Vec<u8> {
    let SynthMp4Opts {
        major,
        codec,
        width,
        height,
        timescale,
        duration_ticks,
        rotation,
        sample_count,
        include_moof,
        include_sinf,
        extra_video_track,
    } = *o;
    let mut ftyp_payload = Vec::new();
    ftyp_payload.extend_from_slice(major);
    ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
    ftyp_payload.extend_from_slice(b"isom");
    let ftyp = wrap_box(b"ftyp", &ftyp_payload);

    let mut mvhd_payload = vec![0u8; 96];
    mvhd_payload[12..16].copy_from_slice(&timescale.to_be_bytes());
    mvhd_payload[16..20].copy_from_slice(&duration_ticks.to_be_bytes());
    let mvhd = wrap_box(b"mvhd", &mvhd_payload);

    let make_video_trak = |track_id: u32| -> Vec<u8> {
        let mut tkhd_payload = vec![0u8; 84];
        tkhd_payload[12..16].copy_from_slice(&track_id.to_be_bytes());
        let (a, b, c, d): (i32, i32, i32, i32) = match rotation {
            90 => (0, 65536, -65536, 0),
            180 => (-65536, 0, 0, -65536),
            270 => (0, -65536, 65536, 0),
            _ => (65536, 0, 0, 65536),
        };
        tkhd_payload[40..44].copy_from_slice(&a.to_be_bytes());
        tkhd_payload[44..48].copy_from_slice(&b.to_be_bytes());
        tkhd_payload[52..56].copy_from_slice(&c.to_be_bytes());
        tkhd_payload[56..60].copy_from_slice(&d.to_be_bytes());
        tkhd_payload[76..80].copy_from_slice(&(width << 16).to_be_bytes());
        tkhd_payload[80..84].copy_from_slice(&(height << 16).to_be_bytes());
        let tkhd = wrap_box(b"tkhd", &tkhd_payload);

        let mut mdhd_payload = vec![0u8; 24];
        mdhd_payload[12..16].copy_from_slice(&timescale.to_be_bytes());
        mdhd_payload[16..20].copy_from_slice(&duration_ticks.to_be_bytes());
        let mdhd = wrap_box(b"mdhd", &mdhd_payload);

        let mut hdlr_payload = vec![0u8; 24];
        hdlr_payload[8..12].copy_from_slice(b"vide");
        let hdlr = wrap_box(b"hdlr", &hdlr_payload);

        let mut stsd_payload = vec![0u8; 40];
        stsd_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_payload[8..12].copy_from_slice(&32u32.to_be_bytes());
        stsd_payload[12..16].copy_from_slice(codec);
        stsd_payload[32..34].copy_from_slice(&(width as u16).to_be_bytes());
        stsd_payload[34..36].copy_from_slice(&(height as u16).to_be_bytes());
        let stsd = wrap_box(b"stsd", &stsd_payload);

        let mut stts_payload = vec![0u8; 24];
        stts_payload[4..8].copy_from_slice(&2u32.to_be_bytes());
        stts_payload[8..12].copy_from_slice(&(sample_count / 2).max(1).to_be_bytes());
        stts_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
        stts_payload[16..20].copy_from_slice(&(sample_count / 2).max(1).to_be_bytes());
        stts_payload[20..24].copy_from_slice(&2000u32.to_be_bytes());
        let stts = wrap_box(b"stts", &stts_payload);

        let mut stsz_payload = vec![0u8; 12];
        stsz_payload[4..8].copy_from_slice(&512u32.to_be_bytes());
        stsz_payload[8..12].copy_from_slice(&sample_count.to_be_bytes());
        let stsz = wrap_box(b"stsz", &stsz_payload);

        let mut stss_payload = vec![0u8; 16];
        stss_payload[4..8].copy_from_slice(&2u32.to_be_bytes());
        stss_payload[8..12].copy_from_slice(&1u32.to_be_bytes());
        stss_payload[12..16].copy_from_slice(&6u32.to_be_bytes());
        let stss = wrap_box(b"stss", &stss_payload);

        let mut stbl_inner = Vec::new();
        stbl_inner.extend(stsd);
        stbl_inner.extend(stts);
        stbl_inner.extend(stsz);
        stbl_inner.extend(stss);
        let stbl = wrap_box(b"stbl", &stbl_inner);

        let mut minf_inner = Vec::new();
        minf_inner.extend(stbl);
        if include_sinf {
            minf_inner.extend(wrap_box(b"sinf", &wrap_box(b"frma", b"avc1")));
        }
        let minf = wrap_box(b"minf", &minf_inner);

        let mut mdia_inner = Vec::new();
        mdia_inner.extend(mdhd);
        mdia_inner.extend(hdlr);
        mdia_inner.extend(minf);
        let mdia = wrap_box(b"mdia", &mdia_inner);

        let mut trak_inner = Vec::new();
        trak_inner.extend(tkhd);
        trak_inner.extend(mdia);
        wrap_box(b"trak", &trak_inner)
    };

    let mut moov_inner = Vec::new();
    moov_inner.extend(mvhd);
    moov_inner.extend(make_video_trak(1));
    if extra_video_track {
        moov_inner.extend(make_video_trak(2));
    }
    let moov = wrap_box(b"moov", &moov_inner);
    let mdat = wrap_box(b"mdat", &[0xAB; 64]);

    let mut full = Vec::new();
    full.extend(ftyp);
    full.extend(moov);
    full.extend(mdat);
    if include_moof {
        full.extend(wrap_box(b"moof", &[0u8; 16]));
    }
    full
}

#[test]
fn valid_h264_mp4_with_rotation_and_vfr_inspects_cleanly() {
    let mp4 = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 1280,
        height: 720,
        timescale: 30_000,
        duration_ticks: 150_000,
        rotation: 90,
        sample_count: 150,
        include_moof: false,
        include_sinf: false,
        extra_video_track: false,
    });
    let meta = inspect_bmff_bytes(&mp4, &VideoBoundsConfig::default());
    assert_eq!(meta.support_status, VideoSupportStatus::Supported);
    assert_eq!(meta.codec, VideoCodecSupport::H264Avc);
    assert_eq!(meta.width, Some(1280));
    assert_eq!(meta.height, Some(720));
    assert_eq!(meta.rotation_deg, 90);
    assert!(meta.is_vfr);
    assert_eq!(meta.keyframe_indices, vec![0, 5]);
    assert!(!meta.provenance_parsed_successfully);
}

#[test]
fn unsupported_codec_fragmented_multi_track_and_encrypted_rejected() {
    let bounds = VideoBoundsConfig::default();
    let hevc = build_synthetic_mp4(&SynthMp4Opts {
        major: b"mp42",
        codec: b"hvc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: false,
        extra_video_track: false,
    });
    assert_eq!(
        inspect_bmff_bytes(&hevc, &bounds).support_status,
        VideoSupportStatus::Unsupported
    );

    let frag = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: true,
        include_sinf: false,
        extra_video_track: false,
    });
    let frag_meta = inspect_bmff_bytes(&frag, &bounds);
    assert_eq!(frag_meta.support_status, VideoSupportStatus::Unsupported);
    assert!(frag_meta.is_fragmented_moof);

    let enc = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"encv",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: true,
        extra_video_track: false,
    });
    assert!(inspect_bmff_bytes(&enc, &bounds).has_encrypted_sinf);
    assert_eq!(
        inspect_bmff_bytes(&enc, &bounds).support_status,
        VideoSupportStatus::Unsupported
    );

    let enc_avc_sinf = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: true,
        extra_video_track: false,
    });
    assert!(inspect_bmff_bytes(&enc_avc_sinf, &bounds).has_encrypted_sinf);
    assert_eq!(
        inspect_bmff_bytes(&enc_avc_sinf, &bounds).support_status,
        VideoSupportStatus::Unsupported
    );

    let multi = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: false,
        extra_video_track: true,
    });
    assert_eq!(
        inspect_bmff_bytes(&multi, &bounds).support_status,
        VideoSupportStatus::Unsupported
    );
}

#[test]
fn resource_limits_and_malformed_boxes_fail_closed() {
    let bounds = VideoBoundsConfig::default();

    // stsz attacker count bomb > 18_000
    let sample_bomb = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 500_000,
        include_moof: false,
        include_sinf: false,
        extra_video_track: false,
    });
    assert_eq!(
        inspect_bmff_bytes(&sample_bomb, &bounds).support_status,
        VideoSupportStatus::ResourceLimitExceeded
    );

    // Zero width bound must fail closed cleanly
    let zero_dim = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 0,
        height: 480,
        timescale: 1000,
        duration_ticks: 3000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: false,
        extra_video_track: false,
    });
    assert_eq!(
        inspect_bmff_bytes(&zero_dim, &bounds).support_status,
        VideoSupportStatus::ResourceLimitExceeded
    );

    // Oversized box largesize u64::MAX
    let mut bad_large = vec![0, 0, 0, 1, b'f', b't', b'y', b'p'];
    bad_large.extend_from_slice(&u64::MAX.to_be_bytes());
    bad_large.extend_from_slice(&[0; 16]);
    assert_eq!(
        inspect_bmff_bytes(&bad_large, &bounds).support_status,
        VideoSupportStatus::ResourceLimitExceeded
    );

    // Impossible small box size = 4
    let small = vec![0, 0, 0, 4, b'f', b't', b'y', b'p', 0, 0, 0, 0];
    assert_eq!(
        inspect_bmff_bytes(&small, &bounds).support_status,
        VideoSupportStatus::Malformed
    );

    // Duration > 60s
    let too_long = build_synthetic_mp4(&SynthMp4Opts {
        major: b"isom",
        codec: b"avc1",
        width: 640,
        height: 480,
        timescale: 1000,
        duration_ticks: 120_000,
        rotation: 0,
        sample_count: 30,
        include_moof: false,
        include_sinf: false,
        extra_video_track: false,
    });
    assert_eq!(
        inspect_bmff_bytes(&too_long, &bounds).support_status,
        VideoSupportStatus::ResourceLimitExceeded
    );
}

#[test]
fn experimental_temporal_commitment_catches_reorder_timestamp_and_deletion() {
    let frames: Vec<TemporalFrameDigest> = (0..4)
        .map(|i| TemporalFrameDigest {
            frame_index: i,
            pts_us: u64::from(i) * 33_333,
            duration_us: 33_333,
            width: 320,
            height: 240,
            frame_rgba8_sha256: sha256_prefixed(&[i as u8; 16]),
        })
        .collect();
    let Ok(bundle) = build_temporal_commitment(&frames, "seq-01") else {
        unreachable!("valid commitment");
    };
    assert!(!bundle.commitment.survives_lossy_recompression);
    assert_eq!(
        bundle.leaf_hashes[1],
        "sha256:2099e7654dabaf8cbb27779973c0e5edf1eb38a4c24dfb3b6a295dcb692c535a"
    );

    let ok = verify_temporal_commitment(&frames, &bundle);
    assert!(ok.valid);
    assert_eq!(ok.matching_frames, 4);

    // Reordering frames caught
    let mut swapped = frames.clone();
    swapped.swap(1, 2);
    let reorder_res = verify_temporal_commitment(&swapped, &bundle);
    assert!(!reorder_res.valid);
    assert!(reorder_res.ordering_mismatch);

    // Timestamp manipulation caught
    let mut ts_edit = frames.clone();
    ts_edit[2].pts_us += 5_000;
    let ts_res = verify_temporal_commitment(&ts_edit, &bundle);
    assert!(!ts_res.valid);
    assert!(ts_res.timestamp_mismatch);

    // Frame deletion caught
    let del_res = verify_temporal_commitment(&frames[..3], &bundle);
    assert!(!del_res.valid);
    assert!(del_res.count_mismatch);

    // Forged bundle with non-sequential frame_index in expected_frames must fail closed
    let mut forged_bundle = bundle;
    forged_bundle.expected_frames[1].frame_index = 0;
    let forged_res = verify_temporal_commitment(&frames, &forged_bundle);
    assert!(!forged_res.valid);
    assert!(forged_res.ordering_mismatch);
    assert!(forged_res.root_mismatch);
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_bmff_inspector(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let cfg = VideoBoundsConfig { max_file_bytes: 4096, ..VideoBoundsConfig::default() };
        let _ = inspect_bmff_bytes(&data, &cfg);
        let _ = extract_mp4_webcodecs_demux_index(&data, &cfg);
    }
}

#[test]
fn real_mp4_fixture_yields_bounded_webcodecs_demux_index() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../experiments/video-fixtures/sample_signed_research_160x120.mp4"
    );
    let Ok(bytes) = std::fs::read(fixture) else {
        unreachable!("read signed mp4 fixture");
    };
    let Ok(idx) = extract_mp4_webcodecs_demux_index(&bytes, &VideoBoundsConfig::default()) else {
        unreachable!("extract webcodecs demux index");
    };
    assert!(idx.codec_string.starts_with("avc1."));
    assert!(!idx.avcc_description_hex.is_empty());
    assert_eq!(idx.width, 160);
    assert_eq!(idx.height, 120);
    assert_eq!(idx.total_samples, 6);
    assert_eq!(idx.samples.len(), idx.total_samples as usize);
    assert!(idx.samples[0].is_keyframe);
    for s in &idx.samples {
        let end = (s.byte_offset as usize).saturating_add(s.byte_size as usize);
        assert!(end <= bytes.len());
    }

    // Truncated bytes reject cleanly without panicking
    let truncated = &bytes[..bytes.len() / 2];
    assert!(extract_mp4_webcodecs_demux_index(truncated, &VideoBoundsConfig::default()).is_err());
}
