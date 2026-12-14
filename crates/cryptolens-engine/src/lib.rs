#![forbid(unsafe_code)]

pub mod capabilities;
pub mod creator;
pub mod error;
pub mod models;
pub mod report;
pub mod verify;

pub use capabilities::{
    discover_native_capabilities, RuntimeVersionInfo, EVIDENCE_BUNDLE_SCHEMA_VERSION,
    PUBLIC_AUDIT_SCHEMA_VERSION,
};
pub use creator::{
    run_creator_signing_workflow, CreatorSignRequest, CreatorSigningReceipt, LocalPemCredential,
    LocalPemSigningProvider, SigningProvider, WatermarkDeclaration,
};
pub use error::EngineError;
pub use models::{
    inspect_local_models, inspect_trust_policy, provision_verified_local_model, LocalModelStatus,
    ModelVersionRef, TrustPolicySummary,
};
pub use report::{
    default_epistemic_disclosures, escape_html, render_csv_header, render_csv_row,
    render_html_report, render_human_report, sanitize_source_label, verify_evidence_bundle,
    write_evidence_bundle, AuditSummary, BundleVerificationOutcome, CryptographicProvenanceCard,
    EngineSection, EvidenceBundleManifest, ExecutionSection, MediaDimensions, MediaSection,
    ProactiveWatermarkCard, RedactMode, SpatialForensicsCard, TemporalForensicsCard,
    UnifiedAuditReport, WarningTiers,
};
pub use verify::{
    inspect_media_contract, sha256_file_bytes, verify_media_contract, CancellationToken,
    NullProgressSink, ProgressSink, UnifiedMediaInspection, VerifyOptions,
};
