use cryptolens_types::CryptolensError;
use thiserror::Error;

/// Structured product error classification decoupling CLI exit codes from internal strings.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("INVALID_ARGUMENTS: {0}")]
    InvalidArguments(String),

    #[error("UNSUPPORTED_MEDIA: {0}")]
    UnsupportedMedia(String),

    #[error("IO_FAILURE: {0}")]
    IoFailure(String),

    #[error("RESOURCE_LIMIT_EXCEEDED: {0}")]
    ResourceLimit(String),

    #[error("CANCELLED: {0}")]
    Cancelled(String),

    #[error("MODEL_GOVERNANCE_ERROR: {0}")]
    ModelGovernance(String),

    #[error("BUNDLE_VERIFICATION_FAILED: {0}")]
    BundleVerification(String),

    #[error("CREATOR_SIGNING_ERROR: {0}")]
    CreatorSigning(String),

    #[error("RUNTIME_FAILURE: {0}")]
    RuntimeFailure(String),
}

impl EngineError {
    /// Deterministic CLI exit code mapping (`M10-T07`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidArguments(_) => 2,
            Self::UnsupportedMedia(_) => 3,
            Self::IoFailure(_) => 4,
            Self::ResourceLimit(_) | Self::Cancelled(_) => 5,
            Self::ModelGovernance(_) | Self::BundleVerification(_) => 4,
            Self::CreatorSigning(_) | Self::RuntimeFailure(_) => 1,
        }
    }
}

impl From<CryptolensError> for EngineError {
    fn from(err: CryptolensError) -> Self {
        match err {
            CryptolensError::UnsupportedFormat(m) => Self::UnsupportedMedia(m),
            CryptolensError::BoundsViolation { detail, .. } => Self::ResourceLimit(detail),
            CryptolensError::MalformedMedia { detail, .. } => Self::UnsupportedMedia(detail),
            CryptolensError::InvalidAssetId(m) | CryptolensError::PolicyViolation(m) => {
                Self::InvalidArguments(m)
            }
            CryptolensError::GraphLimitExceeded(m) => Self::ResourceLimit(m),
            CryptolensError::SerializationError(m)
            | CryptolensError::C2paError(m)
            | CryptolensError::TrustPolicyError(m) => Self::RuntimeFailure(m),
        }
    }
}
