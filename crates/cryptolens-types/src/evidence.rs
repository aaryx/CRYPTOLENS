use crate::error::CryptolensError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub fn is_valid_sha256_asset_id(id: &str) -> bool {
    let Some(hex_part) = id.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EvidenceClass {
    #[serde(rename = "CRYPTOGRAPHIC_FACT")]
    CryptographicFact,
    #[serde(rename = "SIGNER_ASSERTION")]
    SignerAssertion,
    #[serde(rename = "TRUST_POLICY_OBSERVATION")]
    TrustPolicyObservation,
    #[serde(rename = "SPATIAL_INTEGRITY_PROOF")]
    SpatialIntegrityProof,
    #[serde(rename = "WATERMARK_OUTPUT")]
    WatermarkOutput,
    #[serde(rename = "PASSIVE_FORENSIC_PREDICTION")]
    PassiveForensicPrediction,
    #[serde(rename = "OPERATIONAL_STATE")]
    OperationalState,
}

impl EvidenceClass {
    #[must_use]
    pub const fn is_deterministic(self) -> bool {
        matches!(
            self,
            Self::CryptographicFact
                | Self::TrustPolicyObservation
                | Self::SpatialIntegrityProof
                | Self::OperationalState
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    Valid,
    Invalid,
    Absent,
    Indeterminate,
    Unsupported,
    Unavailable,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustStatus {
    TrustedVerified,
    TrustedOfflineUnchecked,
    Untrusted,
    Revoked,
    Expired,
    SelfAsserted,
    NotApplicable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SubjectScope {
    WholeAsset,
    TileSet,
    PixelMask,
    MetadataBox,
    FrameRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpatialReferenceMode {
    FullLeaves,
    SubsetProofs,
    RootOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectRegion {
    pub scope: SubjectScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tile_coords: Option<Vec<[u32; 2]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_mode: Option<SpatialReferenceMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl SubjectRegion {
    #[must_use]
    pub fn whole_asset() -> Self {
        Self {
            scope: SubjectScope::WholeAsset,
            tile_coords: None,
            reference_mode: None,
            detail: None,
        }
    }

    #[must_use]
    pub fn metadata_box(detail: impl Into<String>) -> Self {
        Self {
            scope: SubjectScope::MetadataBox,
            tile_coords: None,
            reference_mode: None,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationInfo {
    pub is_probabilistic: bool,
    pub calibrated: bool,
    pub score: Option<f64>,
    pub ece: Option<f64>,
    pub empirical_fpr: Option<f64>,
    pub threshold_applied: Option<f64>,
    pub calibration_method: Option<String>,
}

fn check_unit_opt(name: &str, val: Option<f64>) -> Result<(), CryptolensError> {
    if let Some(v) = val {
        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
            return Err(CryptolensError::PolicyViolation(format!(
                "{name} must be finite in [0.0, 1.0], got {v}"
            )));
        }
    }
    Ok(())
}

impl CalibrationInfo {
    pub fn new(
        is_probabilistic: bool,
        calibrated: bool,
        score: Option<f64>,
        ece: Option<f64>,
        empirical_fpr: Option<f64>,
        threshold_applied: Option<f64>,
        calibration_method: Option<String>,
    ) -> Result<Self, CryptolensError> {
        check_unit_opt("score", score)?;
        check_unit_opt("ece", ece)?;
        check_unit_opt("empirical_fpr", empirical_fpr)?;
        check_unit_opt("threshold_applied", threshold_applied)?;
        if !is_probabilistic && score.is_some() {
            return Err(CryptolensError::PolicyViolation(
                "non-probabilistic CalibrationInfo must not carry score".to_string(),
            ));
        }
        Ok(Self {
            is_probabilistic,
            calibrated,
            score,
            ece,
            empirical_fpr,
            threshold_applied,
            calibration_method,
        })
    }

    #[must_use]
    pub fn deterministic() -> Self {
        Self {
            is_probabilistic: false,
            calibrated: false,
            score: None,
            ece: None,
            empirical_fpr: None,
            threshold_applied: None,
            calibration_method: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    OfflineStrict,
    CachedTrustBundle,
    OnlineAuthorized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEnvironment {
    pub mode: ExecutionMode,
    pub network_egress_allowed: bool,
    pub runtime: String,
}

impl ExecutionEnvironment {
    pub fn new(
        mode: ExecutionMode,
        network_egress_allowed: bool,
        runtime: impl Into<String>,
    ) -> Result<Self, CryptolensError> {
        let rt = runtime.into();
        if mode == ExecutionMode::OfflineStrict && network_egress_allowed {
            return Err(CryptolensError::PolicyViolation(
                "offline_strict mode cannot allow network egress".to_string(),
            ));
        }
        if rt.trim().is_empty() {
            return Err(CryptolensError::PolicyViolation(
                "runtime must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            mode,
            network_egress_allowed,
            runtime: rt,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub schema_version: String,
    pub evidence_id: String,
    pub evidence_source: String,
    pub evidence_class: EvidenceClass,
    pub claim_type: String,
    pub asset_id: String,
    pub subject_region: SubjectRegion,
    pub verification_status: VerificationStatus,
    pub trust_status: TrustStatus,
    pub observed_at: String,
    pub algorithm_version: String,
    pub model_version: Option<String>,
    pub calibration: Option<CalibrationInfo>,
    pub failure_reason: Option<String>,
    pub supporting_artifact_hashes: BTreeMap<String, String>,
    pub policy_version: String,
    pub execution_environment: ExecutionEnvironment,
    pub attributes: BTreeMap<String, serde_json::Value>,
    pub limitations: Vec<String>,
}

impl EvidenceRecord {
    #[must_use]
    pub fn builder() -> EvidenceRecordBuilder {
        EvidenceRecordBuilder::default()
    }

    pub fn validate(&self) -> Result<(), CryptolensError> {
        if self.schema_version != "cryptolens.evidence.v1" {
            return Err(CryptolensError::PolicyViolation(format!(
                "unsupported schema_version: {}",
                self.schema_version
            )));
        }
        if self.evidence_id.is_empty() || self.evidence_id.len() > 128 {
            return Err(CryptolensError::PolicyViolation(
                "evidence_id must be 1..128 chars".into(),
            ));
        }
        if self.evidence_source.is_empty() || self.evidence_source.len() > 128 {
            return Err(CryptolensError::PolicyViolation(
                "evidence_source must be 1..128 chars".into(),
            ));
        }
        if self.claim_type.is_empty() || self.claim_type.len() > 128 {
            return Err(CryptolensError::PolicyViolation(
                "claim_type must be 1..128 chars".into(),
            ));
        }
        if !is_valid_sha256_asset_id(&self.asset_id) {
            return Err(CryptolensError::InvalidAssetId(self.asset_id.clone()));
        }
        if self.observed_at.trim().is_empty()
            || self.algorithm_version.trim().is_empty()
            || self.policy_version.trim().is_empty()
        {
            return Err(CryptolensError::PolicyViolation(
                "observed_at, algorithm_version, and policy_version are required".into(),
            ));
        }
        if self.limitations.is_empty() || self.limitations.iter().any(|l| l.trim().is_empty()) {
            return Err(CryptolensError::PolicyViolation(
                "limitations must be a non-empty list of non-empty strings".into(),
            ));
        }
        for (k, v) in &self.supporting_artifact_hashes {
            if !is_valid_sha256_asset_id(v) {
                return Err(CryptolensError::InvalidAssetId(format!("{k}: {v}")));
            }
        }
        if let Some(cal) = &self.calibration {
            if self.evidence_class.is_deterministic() && cal.is_probabilistic {
                return Err(CryptolensError::PolicyViolation(
                    "deterministic evidence class cannot carry is_probabilistic=true".into(),
                ));
            }
            check_unit_opt("score", cal.score)?;
            check_unit_opt("ece", cal.ece)?;
            check_unit_opt("empirical_fpr", cal.empirical_fpr)?;
            check_unit_opt("threshold_applied", cal.threshold_applied)?;
        }
        if self.evidence_class == EvidenceClass::SpatialIntegrityProof
            && self.subject_region.reference_mode == Some(SpatialReferenceMode::RootOnly)
            && self
                .subject_region
                .tile_coords
                .as_ref()
                .is_some_and(|c| !c.is_empty())
        {
            return Err(CryptolensError::PolicyViolation(
                "ROOT_ONLY spatial proof must not carry tile_coords".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct EvidenceRecordBuilder {
    evidence_id: String,
    evidence_source: String,
    evidence_class: Option<EvidenceClass>,
    claim_type: String,
    asset_id: String,
    subject_region: Option<SubjectRegion>,
    verification_status: Option<VerificationStatus>,
    trust_status: Option<TrustStatus>,
    observed_at: String,
    algorithm_version: String,
    model_version: Option<String>,
    calibration: Option<CalibrationInfo>,
    failure_reason: Option<String>,
    supporting_artifact_hashes: BTreeMap<String, String>,
    policy_version: String,
    execution_environment: Option<ExecutionEnvironment>,
    attributes: BTreeMap<String, serde_json::Value>,
    limitations: Vec<String>,
}

impl EvidenceRecordBuilder {
    pub fn evidence_id(mut self, v: impl Into<String>) -> Self {
        self.evidence_id = v.into();
        self
    }
    pub fn evidence_source(mut self, v: impl Into<String>) -> Self {
        self.evidence_source = v.into();
        self
    }
    pub fn evidence_class(mut self, v: EvidenceClass) -> Self {
        self.evidence_class = Some(v);
        self
    }
    pub fn claim_type(mut self, v: impl Into<String>) -> Self {
        self.claim_type = v.into();
        self
    }
    pub fn asset_id(mut self, v: impl Into<String>) -> Self {
        self.asset_id = v.into();
        self
    }
    pub fn subject_region(mut self, v: SubjectRegion) -> Self {
        self.subject_region = Some(v);
        self
    }
    pub fn verification_status(mut self, v: VerificationStatus) -> Self {
        self.verification_status = Some(v);
        self
    }
    pub fn trust_status(mut self, v: TrustStatus) -> Self {
        self.trust_status = Some(v);
        self
    }
    pub fn observed_at(mut self, v: impl Into<String>) -> Self {
        self.observed_at = v.into();
        self
    }
    pub fn algorithm_version(mut self, v: impl Into<String>) -> Self {
        self.algorithm_version = v.into();
        self
    }
    pub fn model_version(mut self, v: Option<String>) -> Self {
        self.model_version = v;
        self
    }
    pub fn calibration(mut self, v: Option<CalibrationInfo>) -> Self {
        self.calibration = v;
        self
    }
    pub fn failure_reason(mut self, v: Option<String>) -> Self {
        self.failure_reason = v;
        self
    }
    pub fn supporting_artifact_hashes(mut self, v: BTreeMap<String, String>) -> Self {
        self.supporting_artifact_hashes = v;
        self
    }
    pub fn policy_version(mut self, v: impl Into<String>) -> Self {
        self.policy_version = v.into();
        self
    }
    pub fn execution_environment(mut self, v: ExecutionEnvironment) -> Self {
        self.execution_environment = Some(v);
        self
    }
    pub fn attributes(mut self, v: BTreeMap<String, serde_json::Value>) -> Self {
        self.attributes = v;
        self
    }
    pub fn limitations(mut self, v: Vec<String>) -> Self {
        self.limitations = v;
        self
    }

    pub fn build(self) -> Result<EvidenceRecord, CryptolensError> {
        let rec = EvidenceRecord {
            schema_version: "cryptolens.evidence.v1".to_string(),
            evidence_id: self.evidence_id,
            evidence_source: self.evidence_source,
            evidence_class: self.evidence_class.ok_or_else(|| {
                CryptolensError::PolicyViolation("evidence_class is required".into())
            })?,
            claim_type: self.claim_type,
            asset_id: self.asset_id,
            subject_region: self
                .subject_region
                .unwrap_or_else(SubjectRegion::whole_asset),
            verification_status: self.verification_status.ok_or_else(|| {
                CryptolensError::PolicyViolation("verification_status is required".into())
            })?,
            trust_status: self.trust_status.ok_or_else(|| {
                CryptolensError::PolicyViolation("trust_status is required".into())
            })?,
            observed_at: self.observed_at,
            algorithm_version: self.algorithm_version,
            model_version: self.model_version,
            calibration: self.calibration,
            failure_reason: self.failure_reason,
            supporting_artifact_hashes: self.supporting_artifact_hashes,
            policy_version: self.policy_version,
            execution_environment: self.execution_environment.ok_or_else(|| {
                CryptolensError::PolicyViolation("execution_environment is required".into())
            })?,
            attributes: self.attributes,
            limitations: self.limitations,
        };
        rec.validate()?;
        Ok(rec)
    }
}
