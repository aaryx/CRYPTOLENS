"""CRYPTOLENS Mission 05 SPECTRA passive image forensics package."""

from .backend import (
    ForensicInferenceError,
    OfflineForensicOnnxBackend,
    OfflineModelLockError,
    RawLearnedForensicOutputs,
)
from .localization import (
    LocalizationPolicyConfig,
    LocalizedRegion,
    PassiveLocalizationResult,
    analyze_passive_localization,
    build_failure_localization_result,
    paint_state_overlay,
)
from .localization_states import (
    STATE_ANALYSIS_UNAVAILABLE,
    STATE_ID_TO_NAME,
    STATE_LOW_RELIABILITY_REGION,
    STATE_PASSIVE_FORENSIC_ANOMALY,
    STATE_PASSIVE_WITHIN_BASELINE,
    STATE_UNKNOWN_REGION,
)
from .preprocessing import (
    FORENSIC_CANON_PROFILE_ID,
    AlignedSpatialMap,
    CanonicalForensicImage,
    ForensicPreprocessError,
    ForensicResourceError,
    ModelLayoutPlan,
    PreprocessLimits,
    canonicalize_for_forensics,
    invert_exif_transform,
    map_output_to_oriented,
    prepare_model_layout,
)
from .reliability import ReliabilityEvaluation, evaluate_reliability_and_abstention
from .reporting import build_localization_report, localization_to_evidence_record

__all__ = [
    "AlignedSpatialMap",
    "CanonicalForensicImage",
    "FORENSIC_CANON_PROFILE_ID",
    "ForensicInferenceError",
    "ForensicPreprocessError",
    "ForensicResourceError",
    "LocalizationPolicyConfig",
    "LocalizedRegion",
    "ModelLayoutPlan",
    "OfflineForensicOnnxBackend",
    "OfflineModelLockError",
    "PassiveLocalizationResult",
    "PreprocessLimits",
    "RawLearnedForensicOutputs",
    "ReliabilityEvaluation",
    "STATE_ANALYSIS_UNAVAILABLE",
    "STATE_ID_TO_NAME",
    "STATE_LOW_RELIABILITY_REGION",
    "STATE_PASSIVE_FORENSIC_ANOMALY",
    "STATE_PASSIVE_WITHIN_BASELINE",
    "STATE_UNKNOWN_REGION",
    "analyze_passive_localization",
    "build_failure_localization_result",
    "build_localization_report",
    "canonicalize_for_forensics",
    "evaluate_reliability_and_abstention",
    "invert_exif_transform",
    "localization_to_evidence_record",
    "map_output_to_oriented",
    "paint_state_overlay",
    "prepare_model_layout",
]
