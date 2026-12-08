use crate::error::CryptolensError;
use crate::evidence::{EvidenceRecord, ExecutionEnvironment, ExecutionMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub schema_version: String,
    pub policy_version: String,
    pub mode: ExecutionMode,
    pub forbid_scalar_averaging: bool,
    pub require_revocation_check_for_full_trust: bool,
    pub trust_list_max_age_days: u32,
    pub passive_suspicion_threshold: f64,
    pub watermark_max_fpr: f64,
    pub min_image_dimension_px: u32,
    pub max_file_bytes: usize,
    pub max_total_pixels: u64,
    pub abstain_on_degraded_input: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            schema_version: "cryptolens.policy.v1".to_string(),
            policy_version: "1.0.0".to_string(),
            mode: ExecutionMode::OfflineStrict,
            forbid_scalar_averaging: true,
            require_revocation_check_for_full_trust: true,
            trust_list_max_age_days: 30,
            passive_suspicion_threshold: 0.5,
            watermark_max_fpr: 1e-3,
            min_image_dimension_px: 64,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_pixels: 24_000_000,
            abstain_on_degraded_input: true,
        }
    }
}

impl PolicyConfig {
    pub fn validate(&self) -> Result<(), CryptolensError> {
        if self.schema_version != "cryptolens.policy.v1" {
            return Err(CryptolensError::PolicyViolation(
                "invalid policy schema_version".into(),
            ));
        }
        if self.policy_version.trim().is_empty() {
            return Err(CryptolensError::PolicyViolation(
                "policy_version must be non-empty".into(),
            ));
        }
        if !matches!(
            self.mode,
            ExecutionMode::OfflineStrict | ExecutionMode::CachedTrustBundle
        ) {
            return Err(CryptolensError::PolicyViolation(format!(
                "unsupported policy mode: {:?}",
                self.mode
            )));
        }
        if !self.forbid_scalar_averaging {
            return Err(CryptolensError::PolicyViolation(
                "Rule 16 violation: forbid_scalar_averaging must be true".into(),
            ));
        }
        if !self.passive_suspicion_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.passive_suspicion_threshold)
        {
            return Err(CryptolensError::PolicyViolation(
                "passive_suspicion_threshold must be finite in [0.0, 1.0]".into(),
            ));
        }
        if !self.watermark_max_fpr.is_finite()
            || self.watermark_max_fpr <= 0.0
            || self.watermark_max_fpr > 0.05
        {
            return Err(CryptolensError::PolicyViolation(
                "watermark_max_fpr must be in (0.0, 0.05]".into(),
            ));
        }
        if self.min_image_dimension_px < 16
            || self.max_file_bytes < 1024
            || self.max_total_pixels < 256
        {
            return Err(CryptolensError::PolicyViolation(
                "invalid bounded resource threshold".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceAxes {
    pub provenance_status: String,
    pub signer_trust: String,
    pub content_integrity: String,
    pub spatial_proof: String,
    pub watermark_evidence: String,
    pub forensic_suspicion: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictRecord {
    pub conflict_id: String,
    pub conflict_code: String,
    pub evidence_ids: Vec<String>,
    pub severity: String,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbstentionInfo {
    pub abstained: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReport {
    pub schema_version: String,
    pub report_id: String,
    pub asset_id: String,
    pub generated_at: String,
    pub policy_version: String,
    pub execution_environment: ExecutionEnvironment,
    pub observations: Vec<EvidenceRecord>,
    pub axes: ProvenanceAxes,
    pub summary_labels: Vec<String>,
    pub primary_summary: String,
    pub conflicts: Vec<ConflictRecord>,
    pub abstention: AbstentionInfo,
    pub decision_trace: Vec<String>,
    pub limitations: Vec<String>,
}

/// Bounded descriptive provenance graph separating verified claim chains
/// from signer-declared actions and unverified ingredient bytes (`M02-T07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceNode {
    pub manifest_label: String,
    pub claim_generator: Option<String>,
    pub is_active: bool,
    pub declared_actions: Vec<String>,
    pub declared_digital_source_types: Vec<String>,
    pub unsupported_assertions: Vec<String>,
    pub signer_trust_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEdge {
    pub from_manifest: String,
    pub to_manifest: Option<String>,
    pub ingredient_title: Option<String>,
    pub relationship: String,
    pub ingredient_manifest_accessible: bool,
    pub validation_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceGraph {
    pub active_manifest_label: Option<String>,
    pub max_depth_limit: usize,
    pub max_nodes_limit: usize,
    pub truncated: bool,
    pub cycle_detected: bool,
    pub nodes: BTreeMap<String, ProvenanceNode>,
    pub edges: Vec<ProvenanceEdge>,
    pub limitations: Vec<String>,
}
