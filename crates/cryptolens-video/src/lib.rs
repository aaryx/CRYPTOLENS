#![forbid(unsafe_code)]

pub mod bmff;
pub mod contract;
pub mod temporal_commit;

pub use bmff::{
    extract_mp4_webcodecs_demux_index, inspect_bmff_bytes, Mp4WebCodecsIndex, Mp4WebCodecsSample,
};
pub use contract::{
    VideoBoundsConfig, VideoCodecSupport, VideoMetadataRecord, VideoSupportStatus,
    VIDEO_CONTRACT_VERSION,
};
pub use temporal_commit::{
    build_temporal_commitment, verify_temporal_commitment, TemporalFrameDigest,
    TemporalSequenceBundle, TemporalSequenceCommitment, TemporalVerificationOutcome,
    TEMPORAL_PROTOCOL_VERSION,
};
