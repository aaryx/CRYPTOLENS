"""M09-T10: Resource-bounded adaptive video frame sampling & coverage tracking.

Strictly separates sampled frames from `UNKNOWN_UNSAMPLED` intervals so partial inspection
is never misrepresented as full-video verification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal

import cv2
import numpy as np

from .decoder import (
    DecodedFrame,
    ProbeStreamSummary,
    VideoDecoderLimits,
    probe_video_stream,
    stream_selected_frames,
)

SamplingStrategy = Literal["uniform", "keyframe", "scene_aware", "dense_bounded"]


@dataclass(frozen=True)
class SampledTimestampRecord:
    frame_index: int
    pts_us: int
    duration_us: int
    is_keyframe: bool


@dataclass(frozen=True)
class UnsampledInterval:
    start_us: int
    end_us: int
    duration_us: int
    gap_frame_count: int
    status: str = "UNKNOWN_UNSAMPLED"


@dataclass
class SamplingPlanResult:
    strategy: SamplingStrategy
    summary: ProbeStreamSummary
    total_frames_scanned: int
    sampled_frames: list[DecodedFrame]
    sampled_timestamps: list[SampledTimestampRecord]
    unexamined_intervals: list[UnsampledInterval]
    frame_coverage_ratio: float
    temporal_span_coverage_ratio: float
    limitations: list[str] = field(default_factory=list)


def _compute_uniform_indices(total_frames: int, budget: int) -> list[int]:
    if total_frames <= 0 or budget <= 0:
        return []
    if total_frames <= budget:
        return list(range(total_frames))
    if budget == 1:
        return [0]
    raw = np.linspace(0, total_frames - 1, num=budget)
    return sorted({int(round(x)) for x in raw})


def _compute_l1_hist_diffs(path: Path, limits: VideoDecoderLimits, scan_cap: int = 1800) -> list[tuple[int, float]]:
    """Cheap low-res L1 Y-histogram difference scan across frames without retaining frames."""
    cap = cv2.VideoCapture(str(path))
    diffs: list[tuple[int, float]] = []
    prev_hist: np.ndarray | None = None
    idx = 0
    try:
        while idx < scan_cap:
            ok, bgr = cap.read()
            if not ok or bgr is None:
                break
            small = cv2.resize(bgr, (64, 36), interpolation=cv2.INTER_AREA)
            gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
            hist = cv2.calcHist([gray], [0], None, [32], [0, 256]).astype(np.float32)
            s = float(np.sum(hist))
            if s > 0:
                hist /= s
            score = 0.0 if prev_hist is None else float(np.sum(np.abs(hist - prev_hist)))
            diffs.append((idx, score))
            prev_hist = hist
            idx += 1
    finally:
        cap.release()
    return diffs


def select_target_indices(
    path: Path,
    *,
    strategy: SamplingStrategy,
    budget: int,
    keyframe_indices: list[int] | None = None,
    limits: VideoDecoderLimits | None = None,
) -> tuple[ProbeStreamSummary, list[int]]:
    lim = limits or VideoDecoderLimits()
    summary = probe_video_stream(path, lim)
    total = max(1, summary.frame_count)
    capped_budget = max(1, min(budget, lim.max_frames_to_decode))

    if strategy == "dense_bounded":
        return summary, list(range(min(total, capped_budget)))

    if strategy == "uniform":
        return summary, _compute_uniform_indices(total, capped_budget)

    if strategy == "keyframe":
        chosen: set[int] = set()
        for kf in (keyframe_indices or [0]):
            if 0 <= kf < total and len(chosen) < capped_budget:
                chosen.add(kf)
        if 0 < total:
            chosen.add(0)
        for u in _compute_uniform_indices(total, capped_budget):
            if len(chosen) >= capped_budget:
                break
            chosen.add(u)
        return summary, sorted(chosen)

    if strategy == "scene_aware":
        diffs = _compute_l1_hist_diffs(path, lim)
        actual_total = max(total, len(diffs))
        base_budget = max(2, capped_budget // 2)
        chosen_sa: set[int] = set(_compute_uniform_indices(actual_total, base_budget))
        chosen_sa.add(0)
        # Allocate remaining half to top transition peaks AND their immediate neighbors
        ranked = sorted(diffs, key=lambda pair: pair[1], reverse=True)
        for peak_idx, score in ranked:
            if len(chosen_sa) >= capped_budget:
                break
            if score < 0.04 and len(chosen_sa) >= base_budget + 2:
                break
            for nbr in (peak_idx - 1, peak_idx, peak_idx + 1):
                if 0 <= nbr < actual_total and len(chosen_sa) < capped_budget:
                    chosen_sa.add(nbr)
        for u in _compute_uniform_indices(actual_total, capped_budget):
            if len(chosen_sa) >= capped_budget:
                break
            chosen_sa.add(u)
        return summary, sorted(chosen_sa)

    raise ValueError(f"Unsupported sampling strategy: {strategy!r}")


def sample_video_bounded(
    path: Path,
    *,
    strategy: SamplingStrategy = "scene_aware",
    budget: int = 16,
    keyframe_indices: list[int] | None = None,
    limits: VideoDecoderLimits | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> SamplingPlanResult:
    """Decode only selected frames and explicitly catalog unexamined `UNKNOWN_UNSAMPLED` gaps."""
    lim = limits or VideoDecoderLimits()
    summary, targets = select_target_indices(
        path, strategy=strategy, budget=budget, keyframe_indices=keyframe_indices, limits=lim
    )
    target_set = set(targets)
    kf_set = set(keyframe_indices or [])

    frames = list(
        stream_selected_frames(
            path,
            target_indices=target_set,
            keyframe_indices=kf_set,
            limits=lim,
            cancel_check=cancel_check,
        )
    )

    timestamps = [
        SampledTimestampRecord(
            frame_index=f.frame_index,
            pts_us=f.pts_us,
            duration_us=f.duration_us,
            is_keyframe=f.is_keyframe,
        )
        for f in frames
    ]

    total_us = int(round(summary.duration_secs * 1_000_000.0))
    gaps: list[UnsampledInterval] = []
    if timestamps:
        if timestamps[0].frame_index > 0 and timestamps[0].pts_us > 0:
            gaps.append(
                UnsampledInterval(
                    start_us=0,
                    end_us=timestamps[0].pts_us,
                    duration_us=timestamps[0].pts_us,
                    gap_frame_count=timestamps[0].frame_index,
                )
            )
        for a, b in zip(timestamps, timestamps[1:]):
            gap_frames = max(0, b.frame_index - a.frame_index - 1)
            gap_start = a.pts_us + a.duration_us
            if gap_frames > 0 and b.pts_us > gap_start:
                gaps.append(
                    UnsampledInterval(
                        start_us=gap_start,
                        end_us=b.pts_us,
                        duration_us=b.pts_us - gap_start,
                        gap_frame_count=gap_frames,
                    )
                )
        last = timestamps[-1]
        tail_start = last.pts_us + last.duration_us
        tail_frames = max(0, summary.frame_count - 1 - last.frame_index)
        if tail_frames > 0 and total_us > tail_start:
            gaps.append(
                UnsampledInterval(
                    start_us=tail_start,
                    end_us=total_us,
                    duration_us=total_us - tail_start,
                    gap_frame_count=tail_frames,
                )
            )

    total_frames = max(summary.frame_count, (timestamps[-1].frame_index + 1) if timestamps else 1)
    frame_cov = min(1.0, len(timestamps) / max(1, total_frames))
    covered_us = sum(t.duration_us for t in timestamps)
    span_cov = min(1.0, covered_us / max(1, total_us)) if total_us > 0 else frame_cov

    limitations = []
    if frame_cov < 0.999:
        limitations.append(
            f"Partial temporal sampling ({len(timestamps)}/{total_frames} frames, coverage={frame_cov:.4f}): unsampled intervals are UNKNOWN_UNSAMPLED, never clean."
        )
    if summary.is_vfr:
        limitations.append("Variable frame rate (VFR) stream: interval estimates include frame-cadence uncertainty.")

    return SamplingPlanResult(
        strategy=strategy,
        summary=summary,
        total_frames_scanned=total_frames,
        sampled_frames=frames,
        sampled_timestamps=timestamps,
        unexamined_intervals=gaps,
        frame_coverage_ratio=round(frame_cov, 4),
        temporal_span_coverage_ratio=round(span_cov, 4),
        limitations=limitations,
    )
