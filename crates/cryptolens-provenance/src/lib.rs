#![forbid(unsafe_code)]

pub mod c2pa_adapter;
pub mod graph;
pub mod ingestion;
pub mod signing;
pub mod spatial_c2pa;
pub mod status_map;
pub mod video_c2pa;

pub use c2pa_adapter::{
    verify_c2pa_asset_bytes, C2paInspectOptions, C2paVerificationOutput, C2PA_SDK_VERSION,
};
pub use graph::build_provenance_graph;
pub use ingestion::{inspect_media_bytes, IngestedAsset, MediaFormat};
pub use signing::{sign_research_asset, ResearchSigningInput};
pub use spatial_c2pa::{
    extract_signed_spatial_assertion, sign_research_asset_with_spatial_commitment,
    verify_candidate_against_c2pa_reference, CandidateVsReferenceOutcome, SignedSpatialAssertion,
    SpatialSigningInput, SPATIAL_ASSERTION_LABEL,
};
pub use status_map::{map_validation_code, MappedStatus};
pub use video_c2pa::{verify_video_c2pa_bytes, VideoProvenanceOutput};
