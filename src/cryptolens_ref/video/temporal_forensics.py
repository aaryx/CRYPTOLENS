"""M09-T11 / M09-T12 / M09-T13: Temporal forensic evidence & candidate interval aggregation.

Computes interpretable, deterministic temporal anomalies with explicit confidence bounds
and benign confounder screening (`STATIC_SCENE`, `FREEZE_FRAME_HOLD`, `NORMAL_SCENE_CUT`,
`VFR_CADENCE_SHIFT`, `TRANSCODE_RECOMPRESSION`). Never assumes an anomaly proves tampering,
and never smoothly interpolates certainty across unsampled frame gaps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

import cv2
import numpy as np

from .decoder import DecodedFrame, compute_frame_rgba8_sha256
from .sampling import SamplingPlanResult


@dataclass(frozen=True)
class TemporalObservationRecord:
    observation_id: str
    signal_family: str
    frame_index_a: int
    frame_index_b: int
    pts_us_a: int
    pts_us_b: int
    metric_value: float
    threshold_reference: float
    anomaly_detected: bool
    benign_explanations: list[str]
    limitations: list[str]


@dataclass(frozen=True)
class TemporalCandidateSegment:
    segment_id: str
    start_us: int
    end_us: int
    boundary_uncertainty_us: int
    start_frame: int
    end_frame: int
    sampling_density_fps: float
    contributing_observation_ids: list[str]
    signal_families: list[str]
    benign_alternatives: list[str]
    confidence_limitations: list[str]


@dataclass
class TemporalForensicsResult:
    observations: list[TemporalObservationRecord]
    candidate_segments: list[TemporalCandidateSegment]
    exact_duplicate_pairs: list[tuple[int, int]]
    near_duplicate_pairs: list[tuple[int, int, int]]
    summary_metrics: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)


def _dhash64(gray: np.ndarray) -> int:
    resized = cv2.resize(gray, (9, 8), interpolation=cv2.INTER_AREA)
    diff = resized[:, 1:] > resized[:, :-1]
    val = 0
    for bit in diff.flatten():
        val = (val << 1) | int(bool(bit))
    return val


def _hamming64(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def _luma_hist(gray: np.ndarray) -> np.ndarray:
    h = cv2.calcHist([gray], [0], None, [32], [0, 256]).astype(np.float64).reshape(-1)
    s = float(np.sum(h))
    return (h / s) if s > 0 else np.full(32, 1.0 / 32.0)


def _jsd(p: np.ndarray, q: np.ndarray) -> float:
    eps = 1e-12
    p_c = np.clip(p, eps, 1.0)
    q_c = np.clip(q, eps, 1.0)
    m = 0.5 * (p_c + q_c)
    kl_pm = float(np.sum(p_c * np.log2(p_c / m)))
    kl_qm = float(np.sum(q_c * np.log2(q_c / m)))
    return max(0.0, 0.5 * (kl_pm + kl_qm))


def _noise_residual_std(gray: np.ndarray) -> float:
    lap = cv2.Laplacian(gray.astype(np.float32), cv2.CV_32F, ksize=3)
    return float(np.std(lap))


def _block_boundary_score(gray: np.ndarray) -> float:
    g = gray.astype(np.float32)
    h, w = g.shape
    if h < 16 or w < 16:
        return 0.0
    v_diff = np.abs(g[:, 1:] - g[:, :-1])
    b_cols = np.arange(7, w - 1, 8)
    if len(b_cols) == 0:
        return 0.0
    bound = float(np.mean(v_diff[:, b_cols]))
    non_b = float(np.mean(v_diff)) + 1e-6
    return bound / non_b


def compute_temporal_iou(
    pred_intervals: list[tuple[int, int]] | list[TemporalCandidateSegment],
    gt_intervals: list[tuple[int, int]] | list[TemporalCandidateSegment],
) -> float:
    """Compute union-over-intersection (tIoU) across two microsecond interval lists."""
    if not pred_intervals and not gt_intervals:
        return 1.0
    if not pred_intervals or not gt_intervals:
        return 0.0

    def _to_pair(item: tuple[int, int] | TemporalCandidateSegment) -> tuple[int, int]:
        if isinstance(item, TemporalCandidateSegment):
            return int(item.start_us), int(item.end_us)
        s, e = item
        return int(s), int(e)

    def _merge(ivs: list[tuple[int, int]] | list[TemporalCandidateSegment]) -> list[tuple[int, int]]:
        pairs = (_to_pair(item) for item in ivs)
        valid = sorted((min(s, e), max(s, e)) for s, e in pairs if e > s)
        out: list[tuple[int, int]] = []
        for s, e in valid:
            if out and s <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((s, e))
        return out

    p_m = _merge(pred_intervals)
    g_m = _merge(gt_intervals)

    inter = 0
    for ps, pe in p_m:
        for gs, ge in g_m:
            s = max(ps, gs)
            e = min(pe, ge)
            if e > s:
                inter += e - s

    p_len = sum(e - s for s, e in p_m)
    g_len = sum(e - s for s, e in g_m)
    union = p_len + g_len - inter
    return round(inter / max(1, union), 6)


def analyze_temporal_forensics(
    sampling: SamplingPlanResult,
    *,
    jsd_threshold: float = 0.22,
    noise_jump_ratio: float = 0.48,
    flow_residual_mad_z: float = 3.5,
) -> TemporalForensicsResult:
    """Evaluate interpretable temporal duplicates, PTS anomalies, and visual consistency."""
    frames: list[DecodedFrame] = sampling.sampled_frames
    if len(frames) < 2:
        return TemporalForensicsResult(
            observations=[],
            candidate_segments=[],
            exact_duplicate_pairs=[],
            near_duplicate_pairs=[],
            summary_metrics={"sampled_count": len(frames), "observation_count": 0},
            limitations=["Fewer than 2 sampled frames; pairwise temporal consistency unavailable."],
        )

    observations: list[TemporalObservationRecord] = []
    exact_dups: list[tuple[int, int]] = []
    near_dups: list[tuple[int, int, int]] = []
    seen_sha: dict[str, DecodedFrame] = {}

    grays: list[np.ndarray] = []
    dhashes: list[int] = []
    hists: list[np.ndarray] = []
    noise_stds: list[float] = []
    block_scores: list[float] = []

    for f in frames:
        sha = compute_frame_rgba8_sha256(f.rgb_u8)
        if sha in seen_sha:
            prev = seen_sha[sha]
            exact_dups.append((prev.frame_index, f.frame_index))
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"dup-exact-{prev.frame_index}-{f.frame_index}",
                    signal_family="exact_frame_duplicate",
                    frame_index_a=prev.frame_index,
                    frame_index_b=f.frame_index,
                    pts_us_a=prev.pts_us,
                    pts_us_b=f.pts_us,
                    metric_value=1.0,
                    threshold_reference=1.0,
                    anomaly_detected=True,
                    benign_explanations=["STATIC_SCENE", "FREEZE_FRAME_HOLD", "CFR_DUPLICATION_PAD"],
                    limitations=["Exact duplicate pixels can result from legitimate freeze frames or static scenes."],
                )
            )
        else:
            seen_sha[sha] = f

        gray = cv2.cvtColor(f.rgb_u8, cv2.COLOR_RGB2GRAY)
        grays.append(gray)
        dhashes.append(_dhash64(gray))
        hists.append(_luma_hist(gray))
        noise_stds.append(_noise_residual_std(gray))
        block_scores.append(_block_boundary_score(gray))

    # Pairwise adjacent checks over actually sampled transitions
    idx_gaps = [
        max(1, frames[i + 1].frame_index - frames[i].frame_index) for i in range(len(frames) - 1)
    ]
    pts_per_step = [
        (frames[i + 1].pts_us - frames[i].pts_us) / float(idx_gaps[i]) for i in range(len(frames) - 1)
    ]
    med_step = float(np.median(pts_per_step)) if pts_per_step else 33_333.0
    if med_step <= 0:
        med_step = 33_333.0

    motion_mags: list[float] = []
    pair_flow_stats: list[tuple[int, float, np.ndarray]] = []
    for i in range(len(frames) - 1):
        small_a = cv2.resize(grays[i], (128, 96), interpolation=cv2.INTER_AREA)
        small_b = cv2.resize(grays[i + 1], (128, 96), interpolation=cv2.INTER_AREA)
        flow = cv2.calcOpticalFlowFarneback(
            small_a, small_b, None, 0.5, 2, 11, 2, 5, 1.1, 0
        )
        mag = np.sqrt(flow[..., 0] ** 2 + flow[..., 1] ** 2)
        mean_mag = float(np.mean(mag))
        motion_mags.append(mean_mag)
        pair_flow_stats.append((i, mean_mag, mag))

    med_motion = float(np.median(motion_mags)) if motion_mags else 0.0
    mad_motion = float(np.median(np.abs(np.asarray(motion_mags) - med_motion))) if motion_mags else 0.0
    mad_scale = max(0.35, 1.4826 * mad_motion)

    for i in range(len(frames) - 1):
        fa, fb = frames[i], frames[i + 1]
        ham = _hamming64(dhashes[i], dhashes[i + 1])
        pix_mae = float(np.mean(np.abs(grays[i].astype(np.int16) - grays[i + 1].astype(np.int16))))
        if ham <= 2 and (fa.frame_index, fb.frame_index) not in exact_dups and pix_mae < 6.0:
            near_dups.append((fa.frame_index, fb.frame_index, ham))
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"dup-near-{fa.frame_index}-{fb.frame_index}",
                    signal_family="near_duplicate_frame",
                    frame_index_a=fa.frame_index,
                    frame_index_b=fb.frame_index,
                    pts_us_a=fa.pts_us,
                    pts_us_b=fb.pts_us,
                    metric_value=float(ham),
                    threshold_reference=2.0,
                    anomaly_detected=True,
                    benign_explanations=["LOW_MOTION_RECORDING", "REENCODE_STATIC_HOLD"],
                    limitations=["Low perceptual delta often occurs naturally on static tripods or dark intervals."],
                )
            )

        # Timestamp cadence discontinuity
        step_i = pts_per_step[i]
        rel_pts_err = abs(step_i - med_step) / med_step
        if step_i <= 0 or rel_pts_err > 0.35:
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"pts-disc-{fa.frame_index}-{fb.frame_index}",
                    signal_family="timestamp_discontinuity",
                    frame_index_a=fa.frame_index,
                    frame_index_b=fb.frame_index,
                    pts_us_a=fa.pts_us,
                    pts_us_b=fb.pts_us,
                    metric_value=round(rel_pts_err, 4),
                    threshold_reference=0.35,
                    anomaly_detected=True,
                    benign_explanations=["VFR_CADENCE_SHIFT", "CAMERA_EXPOSURE_DROP"],
                    limitations=["PTS shifts occur routinely in mobile VFR capture and screen recordings."],
                )
            )

        # Luminance JSD & noise residual jump
        jsd_val = _jsd(hists[i], hists[i + 1])
        na, nb = noise_stds[i], noise_stds[i + 1]
        noise_rel = abs(nb - na) / max(1e-3, max(na, nb))
        block_delta = abs(block_scores[i + 1] - block_scores[i])
        _, mean_mag, mag_map = pair_flow_stats[i]
        flow_z = abs(mean_mag - med_motion) / mad_scale
        spatial_flow_p95 = float(np.percentile(mag_map, 95))

        is_scene_cut = jsd_val >= jsd_threshold and mean_mag > 1.5
        if jsd_val >= jsd_threshold:
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"vis-jsd-{fa.frame_index}-{fb.frame_index}",
                    signal_family="luminance_discontinuity",
                    frame_index_a=fa.frame_index,
                    frame_index_b=fb.frame_index,
                    pts_us_a=fa.pts_us,
                    pts_us_b=fb.pts_us,
                    metric_value=round(jsd_val, 5),
                    threshold_reference=jsd_threshold,
                    anomaly_detected=True,
                    benign_explanations=["NORMAL_SCENE_CUT", "EXPOSURE_OR_FLASH_CHANGE"],
                    limitations=["Cannot distinguish edited splice from legitimate scene transition without spatial/provenance cues."],
                )
            )

        # Noise / compression residual discontinuity independent of gentle motion
        if noise_rel >= noise_jump_ratio or block_delta >= 0.35:
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"res-jump-{fa.frame_index}-{fb.frame_index}",
                    signal_family="forensic_residual_discontinuity",
                    frame_index_a=fa.frame_index,
                    frame_index_b=fb.frame_index,
                    pts_us_a=fa.pts_us,
                    pts_us_b=fb.pts_us,
                    metric_value=round(max(noise_rel, block_delta), 5),
                    threshold_reference=noise_jump_ratio,
                    anomaly_detected=True,
                    benign_explanations=["KEYFRAME_BITRATE_SHIFT", "NORMAL_SCENE_CUT"] if is_scene_cut else ["GOP_I_FRAME_REFRESH", "TRANSCODE_RECOMPRESSION"],
                    limitations=["Codec QP changes at I/IDR boundaries frequently shift high-frequency residual energy."],
                )
            )

        if flow_z >= flow_residual_mad_z and not is_scene_cut and spatial_flow_p95 > 1.8:
            observations.append(
                TemporalObservationRecord(
                    observation_id=f"flow-spike-{fa.frame_index}-{fb.frame_index}",
                    signal_family="optical_flow_discontinuity",
                    frame_index_a=fa.frame_index,
                    frame_index_b=fb.frame_index,
                    pts_us_a=fa.pts_us,
                    pts_us_b=fb.pts_us,
                    metric_value=round(flow_z, 4),
                    threshold_reference=flow_residual_mad_z,
                    anomaly_detected=True,
                    benign_explanations=["RAPID_CAMERA_PAN", "OCCLUSION_OR_SUBJECT_ENTRY"],
                    limitations=["Flow spikes cannot identify deepfake manipulation on their own (M09-T12)."],
                )
            )

    # Aggregate adjacent/overlapping anomalous intervals AND pair short-span entry/exit splice boundary cuts (<= 950ms)
    anomalous = [o for o in observations if o.anomaly_detected]
    anomalous_sorted = sorted(anomalous, key=lambda o: (o.pts_us_a, o.pts_us_b))

    cut_families = {"luminance_discontinuity", "forensic_residual_discontinuity"}
    merged_groups: list[list[TemporalObservationRecord]] = []
    max_bridge_us = int(max(med_step * 2.5, 250_000))
    for obs in anomalous_sorted:
        if not merged_groups:
            merged_groups.append([obs])
            continue
        last_obs = merged_groups[-1][-1]
        gap_us = obs.pts_us_a - last_obs.pts_us_b
        if gap_us <= max_bridge_us:
            merged_groups[-1].append(obs)
        elif (
            obs.signal_family in cut_families
            and last_obs.signal_family in cut_families
            and gap_us <= 950_000
            and len(merged_groups[-1]) <= 4
        ):
            # Entry cut + exit cut bracketing an inserted foreign sub-clip
            merged_groups[-1].append(obs)
        else:
            merged_groups.append([obs])

    segments: list[TemporalCandidateSegment] = []
    for s_idx, grp in enumerate(merged_groups):
        s_us = min(o.pts_us_a for o in grp)
        e_us = max(o.pts_us_b for o in grp)
        f_a = min(o.frame_index_a for o in grp)
        f_b = max(o.frame_index_b for o in grp)
        # Boundary uncertainty equals nearest unsampled half-stride around segment endpoints
        unc_us = int(round(max(med_step, (e_us - s_us) / max(1, len(grp)) * 0.5)))
        fams = sorted({o.signal_family for o in grp})
        benign = sorted({b for o in grp for b in o.benign_explanations})
        dur_s = max(1e-6, (e_us - s_us) / 1_000_000.0)
        sampled_in_span = sum(1 for f in frames if s_us <= f.pts_us <= e_us)
        dens_fps = round(sampled_in_span / dur_s, 3)

        segments.append(
            TemporalCandidateSegment(
                segment_id=f"seg-{s_idx:03d}",
                start_us=s_us,
                end_us=e_us,
                boundary_uncertainty_us=unc_us,
                start_frame=f_a,
                end_frame=f_b,
                sampling_density_fps=dens_fps,
                contributing_observation_ids=[o.observation_id for o in grp],
                signal_families=fams,
                benign_alternatives=benign,
                confidence_limitations=[
                    "Statistical temporal signal only; not calibrated proof of editing.",
                    f"Segment boundary uncertainty +/- {unc_us} us under {sampling.strategy} sampling.",
                ],
            )
        )

    return TemporalForensicsResult(
        observations=observations,
        candidate_segments=segments,
        exact_duplicate_pairs=exact_dups,
        near_duplicate_pairs=near_dups,
        summary_metrics={
            "sampled_count": len(frames),
            "observation_count": len(observations),
            "candidate_segment_count": len(segments),
            "exact_duplicate_count": len(exact_dups),
            "near_duplicate_count": len(near_dups),
            "median_frame_step_us": round(med_step, 1),
        },
        limitations=[
            "Temporal visual and cadence heuristics are NOT reliable deepfake detectors and have benign explanations (scene cuts, VFR, static holds, codec GOP refreshes)."
        ],
    )
