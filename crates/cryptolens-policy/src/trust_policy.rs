use cryptolens_types::{
    sha256_prefixed, CryptolensError, ExecutionMode, PolicyConfig, TrustStatus,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustProfile {
    ResearchOnlyTest,
    ExplicitUserTrust,
    StandardAligned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimestampStatus {
    VerifiedTrusted,
    Untrusted,
    MismatchOrMalformed,
    OutsideValidity,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationStatus {
    NotRevokedStapled,
    Revoked,
    SkippedOffline,
    Inaccessible,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicyConfig {
    pub schema_version: String,
    pub trust_policy_version: String,
    pub profile: TrustProfile,
    pub allow_self_signed: bool,
    pub require_valid_eku: bool,
    pub allowed_ekus: Vec<String>,
    pub require_key_usage_digital_signature: bool,
    pub require_trusted_tsa_for_expired_cert: bool,
    pub require_revocation_check_for_full_trust: bool,
    pub max_trust_list_age_days: u64,
    pub trust_list_issued_epoch: u64,
    pub anchor_sha256_pins: Vec<String>,
    pub policy_digest_sha256: String,
}

impl TrustPolicyConfig {
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut copy = self.clone();
        copy.policy_digest_sha256 = String::new();
        let bytes = serde_json::to_vec(&copy).unwrap_or_default();
        sha256_prefixed(&bytes)
    }

    pub fn validate(&self) -> Result<(), CryptolensError> {
        if self.schema_version != "cryptolens.trust_policy.v1" {
            return Err(CryptolensError::TrustPolicyError(
                "invalid trust-policy schema_version".into(),
            ));
        }
        if self.trust_policy_version.trim().is_empty() {
            return Err(CryptolensError::TrustPolicyError(
                "trust_policy_version must be non-empty".into(),
            ));
        }
        if self.allow_self_signed {
            return Err(CryptolensError::TrustPolicyError(
                "allow_self_signed=true violates fail-closed trust policy".into(),
            ));
        }
        if self.allowed_ekus.is_empty() {
            return Err(CryptolensError::TrustPolicyError(
                "allowed_ekus must be non-empty".into(),
            ));
        }
        if !(1..=365).contains(&self.max_trust_list_age_days) {
            return Err(CryptolensError::TrustPolicyError(
                "max_trust_list_age_days must be in 1..=365".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn research_only_default(issued_epoch: u64) -> Self {
        let mut cfg = Self {
            schema_version: "cryptolens.trust_policy.v1".to_string(),
            trust_policy_version: "research-pki-1.0.0".to_string(),
            profile: TrustProfile::ResearchOnlyTest,
            allow_self_signed: false,
            require_valid_eku: true,
            allowed_ekus: vec![
                "1.3.6.1.5.5.7.3.4".to_string(),  // emailProtection (C2PA profile)
                "1.3.6.1.5.5.7.3.36".to_string(), // id-kp-documentSigning
            ],
            require_key_usage_digital_signature: true,
            require_trusted_tsa_for_expired_cert: true,
            require_revocation_check_for_full_trust: true,
            max_trust_list_age_days: 30,
            trust_list_issued_epoch: issued_epoch,
            anchor_sha256_pins: Vec::new(),
            policy_digest_sha256: String::new(),
        };
        cfg.policy_digest_sha256 = cfg.compute_digest();
        cfg
    }

    #[must_use]
    pub fn explicit_user_default(issued_epoch: u64) -> Self {
        let mut cfg = Self::research_only_default(issued_epoch);
        cfg.trust_policy_version = "user-explicit-1.0.0".to_string();
        cfg.profile = TrustProfile::ExplicitUserTrust;
        cfg.policy_digest_sha256 = cfg.compute_digest();
        cfg
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInputs {
    pub signature_math_valid: bool,
    pub path_valid_to_anchor: bool,
    pub anchor_id: Option<String>,
    pub within_validity_period: bool,
    pub key_usage_valid: bool,
    pub eku_valid: bool,
    pub has_trusted_signing_time: bool,
    pub timestamp_status: TimestampStatus,
    pub revocation_status: RevocationStatus,
    pub trust_list_issued_epoch: Option<u64>,
    pub now_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAssessment {
    pub profile: TrustProfile,
    pub trust_policy_version: String,
    pub trust_policy_digest_sha256: String,
    pub signature_math_valid: bool,
    pub path_valid_to_anchor: bool,
    pub anchor_id: Option<String>,
    pub within_validity_period: bool,
    pub constraints_valid: bool,
    pub revocation_status: RevocationStatus,
    pub timestamp_status: TimestampStatus,
    pub trust_list_stale: bool,
    pub production_trusted: bool,
    pub resolved_trust_status: TrustStatus,
    pub policy_notes: Vec<String>,
}

/// Evaluates PKI trust strictly separating cryptographic validity, trust anchors,
/// constraints, timestamps, revocation knowledge, trust-store freshness, and research profile bounds.
#[must_use]
pub fn evaluate_trust_assessment(
    inputs: &TrustInputs,
    trust_policy: &TrustPolicyConfig,
    runtime_policy: &PolicyConfig,
) -> TrustAssessment {
    let mut notes = Vec::new();
    let constraints_valid = (!trust_policy.require_key_usage_digital_signature
        || inputs.key_usage_valid)
        && (!trust_policy.require_valid_eku || inputs.eku_valid);

    let max_age_secs = trust_policy.max_trust_list_age_days.saturating_mul(86_400);
    let trust_list_stale = inputs
        .trust_list_issued_epoch
        .is_some_and(|issued| inputs.now_epoch.saturating_sub(issued) > max_age_secs);
    if trust_list_stale {
        notes.push(
            "Configured trust bundle exceeds max_trust_list_age_days freshness threshold.".into(),
        );
    }

    if trust_policy.profile == TrustProfile::ResearchOnlyTest {
        notes.push("Research-only test trust profile: credentials MUST NEVER be represented as production-trusted.".into());
    }

    let tsa_rescues_expiry = inputs.within_validity_period
        || (inputs.has_trusted_signing_time
            && inputs.timestamp_status == TimestampStatus::VerifiedTrusted);

    let resolved_trust_status = if !inputs.signature_math_valid {
        notes.push("Claim signature verification did not pass.".into());
        TrustStatus::Untrusted
    } else if inputs.revocation_status == RevocationStatus::Revoked {
        notes.push("Signing certificate reported as revoked.".into());
        TrustStatus::Revoked
    } else if !tsa_rescues_expiry {
        notes.push(
            "Signing certificate is outside validity period without trusted RFC 3161 TSA coverage."
                .into(),
        );
        TrustStatus::Expired
    } else if !inputs.path_valid_to_anchor || !constraints_valid {
        if !constraints_valid {
            notes.push(
                "Certificate KeyUsage or ExtendedKeyUsage failed C2PA profile constraints.".into(),
            );
        } else {
            notes.push("Certificate chain does not resolve to an explicit trust anchor.".into());
        }
        TrustStatus::Untrusted
    } else if trust_list_stale {
        TrustStatus::Unknown
    } else if inputs.revocation_status == RevocationStatus::NotRevokedStapled
        && (runtime_policy.mode != ExecutionMode::OfflineStrict
            || !runtime_policy.require_revocation_check_for_full_trust
            || inputs.revocation_status == RevocationStatus::NotRevokedStapled)
    {
        TrustStatus::TrustedVerified
    } else {
        notes.push("Certificate anchor validated without verified live/stapled revocation status (offline uncertainty preserved).".into());
        TrustStatus::TrustedOfflineUnchecked
    };

    let production_trusted = trust_policy.profile != TrustProfile::ResearchOnlyTest
        && matches!(
            resolved_trust_status,
            TrustStatus::TrustedVerified | TrustStatus::TrustedOfflineUnchecked
        );

    TrustAssessment {
        profile: trust_policy.profile,
        trust_policy_version: trust_policy.trust_policy_version.clone(),
        trust_policy_digest_sha256: trust_policy.policy_digest_sha256.clone(),
        signature_math_valid: inputs.signature_math_valid,
        path_valid_to_anchor: inputs.path_valid_to_anchor,
        anchor_id: inputs.anchor_id.clone(),
        within_validity_period: inputs.within_validity_period,
        constraints_valid,
        revocation_status: inputs.revocation_status,
        timestamp_status: inputs.timestamp_status,
        trust_list_stale,
        production_trusted,
        resolved_trust_status,
        policy_notes: notes,
    }
}
