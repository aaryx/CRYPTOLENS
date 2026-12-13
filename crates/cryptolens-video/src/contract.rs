use serde::{Deserialize, Serialize};

pub const VIDEO_CONTRACT_VERSION: &str = "cryptolens.video.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VideoSupportStatus {
    Supported,
    Unsupported,
    Malformed,
    ResourceLimitExceeded,
    PartiallyVerified,
    SuccessfullyVerified,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VideoCodecSupport {
    H264Avc,
    UnsupportedCodec,
    EncryptedTrack,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VideoBoundsConfig {
    pub max_file_bytes: usize,
    pub max_duration_secs: f64,
    pub max_width: u32,
    pub max_height: u32,
    pub max_total_pixels_per_frame: u64,
    pub max_bmff_boxes: usize,
    pub max_box_depth: usize,
    pub max_sample_table_entries: u64,
    pub max_sampled_frames: usize,
    pub allow_fragmented_mp4: bool,
}

impl Default for VideoBoundsConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_duration_secs: 60.0,
            max_width: 3840,
            max_height: 2160,
            max_total_pixels_per_frame: 3840 * 2160,
            max_bmff_boxes: 65_536,
            max_box_depth: 16,
            max_sample_table_entries: 18_000,
            max_sampled_frames: 90,
            allow_fragmented_mp4: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoMetadataRecord {
    pub contract_version: String,
    pub support_status: VideoSupportStatus,
    pub container_brand: Option<String>,
    pub compatible_brands: Vec<String>,
    pub byte_len: usize,
    pub asset_id: String,
    pub duration_secs: Option<f64>,
    pub timescale: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub rotation_deg: u16,
    pub codec: VideoCodecSupport,
    pub codec_fourcc: Option<String>,
    pub nominal_fps: Option<f64>,
    pub is_vfr: bool,
    pub is_fragmented_moof: bool,
    pub has_c2pa_uuid: bool,
    pub has_encrypted_sinf: bool,
    pub video_track_id: Option<u32>,
    pub video_track_count: u32,
    pub audio_track_count: u32,
    pub sample_count: u64,
    pub keyframe_indices: Vec<u32>,
    pub box_count: usize,
    pub box_types_seen: Vec<String>,
    pub provenance_parsed_successfully: bool,
    pub limitations: Vec<String>,
    pub failure_reason: Option<String>,
}
