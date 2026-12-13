#![forbid(unsafe_code)]

pub mod bounds;
pub mod dependency_graph;
pub mod fusion_v2;
pub mod reconcile;
pub mod scheduler;
pub mod trust_policy;

pub use bounds::validate_media_bounds;
pub use dependency_graph::{analyze_evidence_dependencies, DependencyGraphAnalysis};
pub use fusion_v2::{
    reconcile_v2, BelnapState, ClaimStateV2, DiscrepancyRecordV2, FusionReportV2, Predicate,
    SelectiveDecisionV2,
};
pub use reconcile::reconcile;
pub use scheduler::{
    schedule_execution, ExecutionPlan, ExecutionProfile, PipelineStage, RuntimeResourceLimits,
    ScheduledStageDecision, SchedulerInputDescriptor, StageScheduleStatus,
};
pub use trust_policy::{
    evaluate_trust_assessment, RevocationStatus, TimestampStatus, TrustAssessment, TrustInputs,
    TrustPolicyConfig, TrustProfile,
};
