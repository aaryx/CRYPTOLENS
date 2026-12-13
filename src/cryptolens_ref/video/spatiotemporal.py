"""M09-T14 / M09-T16 / M09-T17: Spatiotemporal frame localization & proactive watermark video probes.

Enforces:
- Lightweight classical analyzers first (`ElaAnalyzer`, `NoiseResidualAnalyzer`).
- Research-only TruFor and heavyweight SAFIRE strictly opt-in (`allow_research_models=True` / DEEP_RESEARCH),
  never auto-loaded per-frame by default.
- Exact source-frame coordinate mapping preserved for every heatmap (`frame_index`, `pts_us`, `width`, `height`).
- Explicit separation of proactive image watermark observations (`TrustMark Q`) from temporal proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import io
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image

from ..forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
from ..forensics.preprocessing import canonicalize_for_forensics
from ..watermark.backend import OfflineTrustMarkOnnxBackend
from .decoder import DecodedFrame


@dataclass(frozen=True)
class FrameLocalizationRecord:
    frame_index: int
    pts_us: int
    width: int
    height: int
    rotation_applied_deg: int
    detector_id: str
    score: float
    anomaly_map_shape: tuple[int, int]
    heatmap_mean: float
    heatmap_max: float
    high_anomaly_fraction: float
    binary_mask_rle: list[int] | None
    limitations: list[str]


@dataclass(frozen=True)
class FrameStabilityMetrics:
    adjacent_pair_count: int
    mean_mask_iou: float | None
    min_mask_iou: float | None
    score_volatility_std: float
    transient_spike_frames: list[int]
    notes: list[str]


@dataclass(frozen=True)
class FrameWatermarkRecord:
    frame_index: int
    pts_us: int
    status: str  # "DECODED_MATCH" | "ABSENT" | "UNDECODABLE" | "UNAVAILABLE"
    mean_abs_logit: float | None
    locator_hex: str | None
    ber_vs_reference: float | None


@dataclass
class SpatiotemporalLocalizationResult:
    frame_localizations: list[FrameLocalizationRecord]
    stability: FrameStabilityMetrics
    watermark_observations: list[FrameWatermarkRecord]
    watermark_summary: dict[str, Any]
    limitations: list[str] = field(default_factory=list)


def _encode_mask_rle_u8(binary_mask: np.ndarray, max_dim: int = 128) -> list[int]:
    """Compact row-major RLE [val, count, val, count, ...] at bounded preview grid preserving exact alignment."""
    h, w = binary_mask.shape
    scale = min(1.0, max_dim / max(1, max(h, w)))
    tw = max(8, int(round(w * scale)))
    th = max(8, int(round(h * scale)))
    small = cv2.resize(binary_mask.astype(np.uint8), (tw, th), interpolation=cv2.INTER_NEAREST).reshape(-1)
    if small.size == 0:
        return []
    out: list[int] = [tw, th]
    cur = int(small[0])
    cnt = 1
    for v in small[1:]:
        iv = int(v)
        if iv == cur:
            cnt += 1
        else:
            out.extend((cur, cnt))
            cur = iv
            cnt = 1
    out.extend((cur, cnt))
    return out


def analyze_frames_spatiotemporal(
    frames: list[DecodedFrame],
    *,
    enable_trustmark: bool = False,
    reference_wm_bits: str | None = None,
    model_lock_path: Path | None = None,
    use_opt_in_trufor: bool = False,
    allow_research_models: bool = False,
    anomaly_pixel_threshold: float = 0.61,
) -> SpatiotemporalLocalizationResult:
    """Inspect sampled oriented video frames cleanly keeping overlays aligned and memory bounded."""
    if not frames:
        return SpatiotemporalLocalizationResult(
            frame_localizations=[],
            stability=FrameStabilityMetrics(0, None, None, 0.0, [], ["No frames evaluated."]),
            watermark_observations=[],
            watermark_summary={"status": "UNAVAILABLE", "reason": "no_frames"},
            limitations=["Zero frames supplied for spatiotemporal localization."],
        )

    ela = ElaAnalyzer()
    noise = NoiseResidualAnalyzer()
    trufor_backend = None
    if use_opt_in_trufor:
        from ..forensics.backend import OfflineForensicOnnxBackend  # noqa: PLC0415

        trufor_backend = OfflineForensicOnnxBackend(
            lock_path=model_lock_path,
            allow_research_models=allow_research_models,
        )

    wm_backend: OfflineTrustMarkOnnxBackend | None = None
    wm_init_unavailable = False
    if enable_trustmark:
        default_root = Path(__file__).resolve().parents[3]
        lock_file = model_lock_path if model_lock_path is not None else (default_root / "models" / "model-lock.json")
        try:
            wm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(lock_file, repo_root=default_root)
        except Exception:
            wm_init_unavailable = True
            wm_backend = None

    locs: list[FrameLocalizationRecord] = []
    binary_masks: list[np.ndarray] = []
    wm_recs: list[FrameWatermarkRecord] = []
    locators_seen: set[str] = set()
    lims: list[str] = [
        "Spatial frame localizations correspond strictly to the explicitly oriented DecodedFrame timestamps; unsampled frames carry no mask.",
    ]

    try:
        for f in frames:
            h, w = int(f.height), int(f.width)
            pil_img = Image.fromarray(f.rgb_u8)
            buf = io.BytesIO()
            pil_img.save(buf, format="PNG")
            png_bytes = buf.getvalue()

            if trufor_backend is not None:
                canon = canonicalize_for_forensics(png_bytes)
                raw_tf = trufor_backend.run_trufor(canon)
                prob_map = raw_tf.anomaly_map
                img_score = float(raw_tf.image_raw_score)
                det_id = raw_tf.model_id
                bin_mask = (prob_map >= anomaly_pixel_threshold).astype(np.uint8)
            else:
                e_res = ela.analyze(pil_img, raw_bytes=png_bytes, image_format="PNG")
                n_res = noise.analyze(pil_img)
                e_map = cv2.resize(e_res.anomaly_map, (w, h), interpolation=cv2.INTER_LINEAR)
                n_map = cv2.resize(n_res.anomaly_map, (w, h), interpolation=cv2.INTER_LINEAR)
                prob_map = 0.5 * e_map + 0.5 * n_map
                img_score = float(
                    np.clip(
                        0.35 * float(np.mean(prob_map)) + 0.65 * float(np.percentile(prob_map, 99.5)),
                        0.0,
                        1.0,
                    )
                )
                det_id = "classical_ela_noise_v1"
                bin_mask = (prob_map >= anomaly_pixel_threshold).astype(np.uint8)

            binary_masks.append(bin_mask)
            locs.append(
                FrameLocalizationRecord(
                    frame_index=f.frame_index,
                    pts_us=f.pts_us,
                    width=w,
                    height=h,
                    rotation_applied_deg=f.rotation_applied_deg,
                    detector_id=det_id,
                    score=round(img_score, 5),
                    anomaly_map_shape=(int(prob_map.shape[0]), int(prob_map.shape[1])),
                    heatmap_mean=round(float(np.mean(prob_map)), 5),
                    heatmap_max=round(float(np.max(prob_map)), 5),
                    high_anomaly_fraction=round(float(np.mean(bin_mask)), 5),
                    binary_mask_rle=_encode_mask_rle_u8(bin_mask),
                    limitations=["Frame-level passive heatmap is a non-cryptographic indicator (Rule 8)."],
                )
            )

            if wm_backend is not None:
                try:
                    dec = wm_backend.decode(pil_img, expected_bitstring=reference_wm_bits)
                    margin = float(dec.confidence_margin)
                    ber = float(dec.ber) if dec.ber is not None else None
                    if dec.detected and dec.payload is not None:
                        loc_hex = dec.payload.locator_hex
                        locators_seen.add(loc_hex)
                        wm_recs.append(
                            FrameWatermarkRecord(
                                frame_index=f.frame_index,
                                pts_us=f.pts_us,
                                status="DECODED_MATCH",
                                mean_abs_logit=round(margin, 4),
                                locator_hex=loc_hex,
                                ber_vs_reference=round(ber, 4) if ber is not None else None,
                            )
                        )
                    elif "ECC" not in dec.status_detail and "ANALYSIS_FAILED" not in dec.status_detail:
                        wm_recs.append(
                            FrameWatermarkRecord(
                                frame_index=f.frame_index,
                                pts_us=f.pts_us,
                                status="ABSENT",
                                mean_abs_logit=round(margin, 4),
                                locator_hex=None,
                                ber_vs_reference=round(ber, 4) if ber is not None else None,
                            )
                        )
                    else:
                        wm_recs.append(
                            FrameWatermarkRecord(
                                frame_index=f.frame_index,
                                pts_us=f.pts_us,
                                status="UNDECODABLE",
                                mean_abs_logit=round(margin, 4),
                                locator_hex=None,
                                ber_vs_reference=round(ber, 4) if ber is not None else None,
                            )
                        )
                except Exception:
                    wm_recs.append(
                        FrameWatermarkRecord(
                            frame_index=f.frame_index,
                            pts_us=f.pts_us,
                            status="UNAVAILABLE",
                            mean_abs_logit=None,
                            locator_hex=None,
                            ber_vs_reference=None,
                        )
                    )
            elif wm_init_unavailable:
                wm_recs.append(
                    FrameWatermarkRecord(
                        frame_index=f.frame_index,
                        pts_us=f.pts_us,
                        status="UNAVAILABLE",
                        mean_abs_logit=None,
                        locator_hex=None,
                        ber_vs_reference=None,
                    )
                )
    finally:
        if trufor_backend is not None:
            trufor_backend.unload_all()

    # Cross-frame localization stability WITHOUT smoothing away brief spikes
    ious: list[float] = []
    for m_a, m_b in zip(binary_masks, binary_masks[1:]):
        if m_a.shape != m_b.shape:
            m_b_r = cv2.resize(m_b, (m_a.shape[1], m_a.shape[0]), interpolation=cv2.INTER_NEAREST)
        else:
            m_b_r = m_b
        inter = int(np.sum((m_a > 0) & (m_b_r > 0)))
        union = int(np.sum((m_a > 0) | (m_b_r > 0)))
        if union > 0:
            ious.append(round(inter / union, 5))

    scores = [l.score for l in locs]
    med_s = float(np.median(scores))
    mad_s = max(0.05, 1.4826 * float(np.median(np.abs(np.asarray(scores) - med_s))))
    spikes = [l.frame_index for l in locs if (l.score - med_s) / mad_s > 3.0 and l.score >= 0.45]

    stability = FrameStabilityMetrics(
        adjacent_pair_count=max(0, len(locs) - 1),
        mean_mask_iou=round(float(np.mean(ious)), 5) if ious else None,
        min_mask_iou=round(float(np.min(ious)), 5) if ious else None,
        score_volatility_std=round(float(np.std(scores)), 5),
        transient_spike_frames=spikes,
        notes=[
            "Brief frame-level anomaly spikes are preserved explicitly rather than temporally smoothed away (M09-T16)."
        ],
    )

    wm_status_counts: dict[str, int] = {}
    for w_r in wm_recs:
        wm_status_counts[w_r.status] = wm_status_counts.get(w_r.status, 0) + 1
    wm_bers = [w_r.ber_vs_reference for w_r in wm_recs if w_r.ber_vs_reference is not None]
    conflicting_wm = len(locators_seen) > 1
    wm_summary = {
        "evaluated": enable_trustmark,
        "frame_count": len(wm_recs),
        "status_counts": wm_status_counts,
        "distinct_locators": sorted(locators_seen),
        "conflicting_locators": conflicting_wm,
        "mean_ber_vs_reference": round(float(np.mean(wm_bers)), 5) if wm_bers else None,
        "recovery_rate": round(wm_status_counts.get("DECODED_MATCH", 0) / max(1, len(wm_recs)), 4) if wm_recs else None,
        "limitations": [
            "Image watermark decoder (TrustMark Q) applied per sampled frame; does not constitute a calibrated video-native cryptographic scheme."
        ],
    }

    return SpatiotemporalLocalizationResult(
        frame_localizations=locs,
        stability=stability,
        watermark_observations=wm_recs,
        watermark_summary=wm_summary,
        limitations=lims,
    )
