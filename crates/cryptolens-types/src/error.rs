use thiserror::Error;

/// Explicit non-panicking error taxonomy separating operational, container,
/// cryptographic, trust-policy, and graph failures.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptolensError {
    #[error("invalid asset identifier (expected sha256:<64 hex>): {0}")]
    InvalidAssetId(String),

    #[error("resource or media bounds violation ({code}): {detail}")]
    BoundsViolation { code: &'static str, detail: String },

    #[error("malformed or truncated media container ({code}): {detail}")]
    MalformedMedia { code: &'static str, detail: String },

    #[error("unsupported media format: {0}")]
    UnsupportedFormat(String),

    #[error("C2PA SDK verification or parsing error: {0}")]
    C2paError(String),

    #[error("policy invariant or validation error: {0}")]
    PolicyViolation(String),

    #[error("trust-policy configuration or validation error: {0}")]
    TrustPolicyError(String),

    #[error("provenance graph limit or cycle violation: {0}")]
    GraphLimitExceeded(String),

    #[error("canonical serialization error: {0}")]
    SerializationError(String),
}
