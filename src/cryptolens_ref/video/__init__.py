"""CRYPTOLENS Mission 09 (CHRONOS) bounded local video provenance & forensics engine."""

from .decoder import (
    DecodedFrame,
    ProbeStreamSummary,
    VideoDecoderError,
    VideoDecoderLimits,
    compute_frame_rgba8_sha256,
    probe_video_stream,
    stream_selected_frames,
)
from .fusion_video import analyze_video_local
from .sampling import (
    SampledTimestampRecord,
    SamplingPlanResult,
    SamplingStrategy,
    UnsampledInterval,
    sample_video_bounded,
    select_target_indices,
)
from .spatiotemporal import (
    FrameLocalizationRecord,
    FrameStabilityMetrics,
    FrameWatermarkRecord,
    SpatiotemporalLocalizationResult,
    analyze_frames_spatiotemporal,
)
from .temporal_forensics import (
    TemporalCandidateSegment,
    TemporalForensicsResult,
    TemporalObservationRecord,
    analyze_temporal_forensics,
    compute_temporal_iou,
)

__all__ = [
    "DecodedFrame",
    "FrameLocalizationRecord",
    "FrameStabilityMetrics",
    "FrameWatermarkRecord",
    "ProbeStreamSummary",
    "SampledTimestampRecord",
    "SamplingPlanResult",
    "SamplingStrategy",
    "SpatiotemporalLocalizationResult",
    "TemporalCandidateSegment",
    "TemporalForensicsResult",
    "TemporalObservationRecord",
    "UnsampledInterval",
    "VideoDecoderError",
    "VideoDecoderLimits",
    "analyze_frames_spatiotemporal",
    "analyze_temporal_forensics",
    "analyze_video_local",
    "compute_frame_rgba8_sha256",
    "compute_temporal_iou",
    "probe_video_stream",
    "sample_video_bounded",
    "select_target_indices",
    "stream_selected_frames",
]
