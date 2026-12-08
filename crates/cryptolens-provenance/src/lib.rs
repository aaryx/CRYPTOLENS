#![forbid(unsafe_code)]

pub mod c2pa_adapter;
pub mod graph;
pub mod ingestion;
pub mod signing;
pub mod status_map;

pub use c2pa_adapter::{
    verify_c2pa_asset_bytes, C2paInspectOptions, C2paVerificationOutput, C2PA_SDK_VERSION,
};
pub use graph::build_provenance_graph;
pub use ingestion::{inspect_media_bytes, IngestedAsset, MediaFormat};
pub use signing::{sign_research_asset, ResearchSigningInput};
pub use status_map::{map_validation_code, MappedStatus};
