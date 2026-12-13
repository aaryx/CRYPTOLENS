"""M09-T18 / M09-T19: Typed video evidence report & non-averaging conflict reconciliation.

Strictly avoids uncalibrated numeric video confidence scores; preserves qualitative
uncertainty, cryptographic precedence, partial sampling warnings, and `implies_authenticity=False`.
"""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from ..runtime.capabilities import RuntimeCapabilityRecord
from .decoder import VideoDecoderError, VideoDecoderLimits
from .sampling import SamplingStrategy, sample_video_bounded
from .spatiotemporal import analyze_frames_spatiotemporal
from .temporal_forensics import analyze_temporal_forensics

ROOT = Path(__file__).resolve().parents[3]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
DEFAULT_RUST_CLI = ROOT / "target" / "release" / _EXE


def _run_rust_verify_video(
    video_path: Path,
    *,
    anchors_path: Path | None = None,
    research_profile: bool = True,
) -> dict[str, Any]:
    cli = DEFAULT_RUST_CLI if DEFAULT_RUST_CLI.exists() else (ROOT / "target" / "debug" / _EXE)
    if not cli.exists():
        return {"cli_available": False, "error": "cryptolens-fixtures binary unavailable"}

    cmd = [str(cli), "verify-video", "--input", str(video_path)]
    if anchors_path is not None:
        cmd.extend(["--anchors", str(anchors_path)])
    if research_profile:
        cmd.append("--research-profile")

    proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        return {
            "cli_available": True,
            "cli_error": proc.stderr.strip() or f"exit={proc.returncode}",
        }
    out = json.loads(proc.stdout)
    out["cli_available"] = True
    return out


def analyze_video_local(
    video_path: Path,
    *,
    anchors_path: Path | None = None,
    research_profile: bool = True,
    sampling_strategy: SamplingStrategy = "scene_aware",
    sampling_budget: int = 16,
    enable_trustmark: bool = False,
    reference_wm_bits: str | None = None,
    use_opt_in_trufor: bool = False,
    allow_research_models: bool = False,
    limits: VideoDecoderLimits | None = None,
    observed_at: str = "2026-12-13T12:00:00Z",
) -> dict[str, Any]:
    """Execute bounded local short-video verification returning schema-validated report v1."""
    lim = limits or VideoDecoderLimits()
    raw_bytes = video_path.read_bytes() if video_path.exists() and video_path.is_file() else b""
    asset_id = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    rep_id = "vid-" + asset_id[7:23]

    cap_rec = RuntimeCapabilityRecord.native_cpu_default().to_dict()
    prov = _run_rust_verify_video(video_path, anchors_path=anchors_path, research_profile=research_profile)

    support_status = prov.get("support_status", "UNSUPPORTED")
    meta = prov.get("metadata", {})
    c2pa_block = prov.get("c2pa") or {}
    bmff_present = bool(prov.get("bmff_hard_binding_present", False))
    bmff_valid = bool(prov.get("bmff_hard_binding_valid", False))
    sig_valid = bool(prov.get("claim_signature_valid", False))
    manifest_present = bool(c2pa_block.get("manifest_present", False))
    trust_status = prov.get("trust_status")
    claimed_actions = list(prov.get("claimed_actions", []))
    ingredient_count = int(prov.get("ingredient_count", 0))
    failure_codes = list(c2pa_block.get("failure_codes", []))
    trusted_ok = trust_status in ("TRUSTED_VERIFIED", "TRUSTED_OFFLINE_UNCHECKED")

    # Reject further frame decode immediately if BMFF contract marks Unsupported/Malformed/ResourceLimitExceeded
    if support_status in ("UNSUPPORTED", "MALFORMED", "RESOURCE_LIMIT_EXCEEDED") or not prov.get("cli_available", True):
        return {
            "schema_version": "cryptolens.video_verification_report.v1",
            "report_id": rep_id,
            "asset_id": asset_id,
            "generated_at": observed_at,
            "mode": "offline_strict",
            "support_status": support_status if prov.get("cli_available", True) else "RESOURCE_LIMIT_EXCEEDED",
            "container_metadata": {
                "contract_version": meta.get("contract_version", "cryptolens.video.v1"),
                "codec": str(meta.get("codec", "UNKNOWN")),
                "width": meta.get("width"),
                "height": meta.get("height"),
                "duration_secs": meta.get("duration_secs"),
                "rotation_deg": int(meta.get("rotation_deg", 0) or 0),
                "is_vfr": bool(meta.get("is_vfr", False)),
                "has_audio_tracks": int(meta.get("audio_track_count", 0) or 0) > 0,
            },
            "provenance": {
                "manifest_present": False,
                "bmff_hard_binding_present": False,
                "bmff_hard_binding_valid": False,
                "claim_signature_valid": False,
                "trust_status": None,
                "claimed_actions": [],
                "ingredient_count": 0,
                "failure_codes": failure_codes,
            },
            "sampling_coverage": {
                "strategy": "none",
                "sampled_count": 0,
                "total_frames_scanned": 0,
                "frame_coverage_ratio": 0.0,
                "temporal_span_coverage_ratio": 0.0,
                "sampled_timestamps": [],
                "unexamined_intervals": [],
                "unsampled_regions_status": "UNKNOWN_UNSAMPLED",
            },
            "temporal_observations": [],
            "frame_evidence": [],
            "candidate_segments": [],
            "watermark_evidence": {"evaluated": False, "status": "UNAVAILABLE"},
            "runtime_capability": cap_rec,
            "conflicts": [],
            "reconciliation": {
                "primary_decision": "UNSUPPORTED_OR_MALFORMED_MEDIA" if support_status in ("UNSUPPORTED", "MALFORMED") else "ABSTAIN_RESOURCE_OR_DECODER_LIMITED",
                "qualitative_uncertainty": "BLOCKED_ERROR",
                "calibrated_video_score": None,
                "requires_human_review": True,
                "skipped_stages_imply_authenticity": False,
                "coverage_complete": False,
                "abstained": True,
                "reasons": [prov.get("failure_reason") or prov.get("cli_error") or "Contract gate blocked decode"],
            },
            "limitations": meta.get("limitations") or ["Contract or BMFF validation blocked video decoding."],
        }

    kf_indices = list(meta.get("keyframe_indices", []))
    try:
        sampling = sample_video_bounded(
            video_path,
            strategy=sampling_strategy,
            budget=sampling_budget,
            keyframe_indices=kf_indices,
            limits=lim,
        )
    except VideoDecoderError as exc:
        return {
            "schema_version": "cryptolens.video_verification_report.v1",
            "report_id": rep_id,
            "asset_id": asset_id,
            "generated_at": observed_at,
            "mode": "offline_strict",
            "support_status": "RESOURCE_LIMIT_EXCEEDED" if "BOUNDS" in exc.code else "MALFORMED",
            "container_metadata": {
                "contract_version": meta.get("contract_version", "cryptolens.video.v1"),
                "codec": str(meta.get("codec", "UNKNOWN")),
                "width": meta.get("width"),
                "height": meta.get("height"),
                "duration_secs": meta.get("duration_secs"),
                "rotation_deg": int(meta.get("rotation_deg", 0) or 0),
                "is_vfr": bool(meta.get("is_vfr", False)),
                "has_audio_tracks": int(meta.get("audio_track_count", 0) or 0) > 0,
            },
            "provenance": {
                "manifest_present": manifest_present,
                "bmff_hard_binding_present": bmff_present,
                "bmff_hard_binding_valid": bmff_valid,
                "claim_signature_valid": sig_valid,
                "trust_status": trust_status,
                "claimed_actions": claimed_actions,
                "ingredient_count": ingredient_count,
                "failure_codes": failure_codes,
            },
            "sampling_coverage": {
                "strategy": "none",
                "sampled_count": 0,
                "total_frames_scanned": 0,
                "frame_coverage_ratio": 0.0,
                "temporal_span_coverage_ratio": 0.0,
                "sampled_timestamps": [],
                "unexamined_intervals": [],
                "unsampled_regions_status": "UNKNOWN_UNSAMPLED",
            },
            "temporal_observations": [],
            "frame_evidence": [],
            "candidate_segments": [],
            "watermark_evidence": {"evaluated": False, "status": "UNAVAILABLE"},
            "runtime_capability": cap_rec,
            "conflicts": [],
            "reconciliation": {
                "primary_decision": "ABSTAIN_RESOURCE_OR_DECODER_LIMITED",
                "qualitative_uncertainty": "BLOCKED_ERROR",
                "calibrated_video_score": None,
                "requires_human_review": True,
                "skipped_stages_imply_authenticity": False,
                "coverage_complete": False,
                "abstained": True,
                "reasons": [str(exc)],
            },
            "limitations": [f"Video decoder stopped safely: {exc}"],
        }

    try:
        temp_res = analyze_temporal_forensics(sampling)
        st_res = analyze_frames_spatiotemporal(
            sampling.sampled_frames,
            enable_trustmark=enable_trustmark,
            reference_wm_bits=reference_wm_bits,
            use_opt_in_trufor=use_opt_in_trufor,
            allow_research_models=allow_research_models,
        )
    finally:
        for fr in sampling.sampled_frames:
            fr.release()

    # Conflict & non-averaging qualitative reconciliation (M09-T19)
    conflicts: list[dict[str, str]] = []
    has_non_static_anomaly = any(
        o.anomaly_detected and o.signal_family not in ("exact_frame_duplicate", "near_duplicate_frame")
        for o in temp_res.observations
    )
    has_any_temporal_anomaly = any(o.anomaly_detected for o in temp_res.observations)
    max_frame_score = max((fe.score for fe in st_res.frame_localizations), default=0.0)
    high_visual_suspicion = has_non_static_anomaly or max_frame_score >= 0.65

    if bmff_valid and sig_valid and trusted_ok and high_visual_suspicion:
        conflicts.append(
            {
                "code": "VCF-01_VALID_PROVENANCE_SUSPICIOUS_VISUAL",
                "severity": "WARNING",
                "description": "Valid C2PA BMFF signature/binding coexists with statistical temporal or frame anomaly; crypto remains authoritative for bytes, while scene/editing semantics remain flagged.",
            }
        )
    if manifest_present and bmff_present and not bmff_valid and not has_any_temporal_anomaly:
        conflicts.append(
            {
                "code": "VCF-02_BROKEN_BMFF_BINDING_CLEAN_VISUAL",
                "severity": "CRITICAL",
                "description": "C2PA BMFF hard binding failed despite clean sampled temporal heuristics (cryptographic mismatch dominates).",
            }
        )
    if sampling.frame_coverage_ratio < 0.999:
        conflicts.append(
            {
                "code": "VCF-05_RESOURCE_LIMITED_PARTIAL_COVERAGE",
                "severity": "INFO",
                "description": f"Only {len(sampling.sampled_timestamps)}/{sampling.total_frames_scanned} frames decoded; unsampled intervals remain UNKNOWN_UNSAMPLED.",
            }
        )
    if st_res.watermark_summary.get("conflicting_locators"):
        conflicts.append(
            {
                "code": "VCF-04_CONFLICTING_FRAME_WATERMARKS",
                "severity": "WARNING",
                "description": f"Multiple distinct watermark locators decoded across frames: {st_res.watermark_summary.get('distinct_locators')}",
            }
        )
    if enable_trustmark and st_res.watermark_summary.get("status_counts", {}).get("UNAVAILABLE"):
        conflicts.append(
            {
                "code": "VCF-04_WATERMARK_UNAVAILABLE",
                "severity": "INFO",
                "description": "TrustMark watermark check was requested but model weights were unavailable offline.",
            }
        )

    reasons: list[str] = []
    abstained = False
    if manifest_present and bmff_present and not bmff_valid:
        decision = "INVALID_PROVENANCE_BMFF_MISMATCH"
        uncertainty = "LOW_CRYPTO_BACKED"
        review = True
        reasons.append("C2PA BMFF hard binding mismatch or missing hard binding.")
    elif manifest_present and (not sig_valid or not trusted_ok):
        decision = "UNTRUSTED_PROVENANCE"
        uncertainty = "MODERATE_PARTIAL_SAMPLING"
        review = True
        reasons.append(f"Manifest present with trust_status={trust_status} and sig_valid={sig_valid}.")
    elif manifest_present and bmff_valid and sig_valid and trusted_ok:
        if high_visual_suspicion:
            decision = "VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY"
            uncertainty = "MODERATE_PARTIAL_SAMPLING"
            review = True
            reasons.append("Valid offline C2PA BMFF binding alongside statistical visual discontinuity.")
        else:
            decision = "VERIFIED_PROVENANCE_CLEAN"
            uncertainty = "LOW_CRYPTO_BACKED" if sampling.frame_coverage_ratio >= 0.99 else "MODERATE_PARTIAL_SAMPLING"
            review = False
            reasons.append("C2PA BMFF signature & hard binding valid offline.")
    else:
        # No manifest present
        if temp_res.candidate_segments or max_frame_score >= 0.65:
            decision = "ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY"
            uncertainty = "HIGH_UNSAMPLED_OR_UNCALIBRATED"
            review = True
            reasons.append("No C2PA manifest; temporal/frame statistical discontinuities require review (benign causes possible).")
        else:
            decision = "ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE"
            uncertainty = "HIGH_UNSAMPLED_OR_UNCALIBRATED"
            abstained = True
            review = True
            reasons.append("Missing provenance is not tampering; passive video indicators are uncalibrated and abstained from authenticity verdict.")

    all_limitations = list(
        dict.fromkeys(
            list(prov.get("limitations", []))
            + list(sampling.limitations)
            + list(temp_res.limitations)
            + list(st_res.limitations)
            + ["Video evidence fusion reports qualitative uncertainty rather than an uncalibrated scalar probability (M09-T19)."]
        )
    )

    return {
        "schema_version": "cryptolens.video_verification_report.v1",
        "report_id": rep_id,
        "asset_id": asset_id,
        "generated_at": observed_at,
        "mode": "offline_strict",
        "support_status": support_status,
        "container_metadata": {
            "contract_version": meta.get("contract_version", "cryptolens.video.v1"),
            "codec": str(meta.get("codec", "UNKNOWN")),
            "width": meta.get("width"),
            "height": meta.get("height"),
            "duration_secs": meta.get("duration_secs"),
            "rotation_deg": int(meta.get("rotation_deg", 0) or 0),
            "is_vfr": bool(meta.get("is_vfr", False)),
            "has_audio_tracks": int(meta.get("audio_track_count", 0) or 0) > 0,
        },
        "provenance": {
            "manifest_present": manifest_present,
            "bmff_hard_binding_present": bmff_present,
            "bmff_hard_binding_valid": bmff_valid,
            "claim_signature_valid": sig_valid,
            "trust_status": trust_status,
            "claimed_actions": claimed_actions,
            "ingredient_count": ingredient_count,
            "failure_codes": failure_codes,
        },
        "sampling_coverage": {
            "strategy": sampling.strategy,
            "sampled_count": len(sampling.sampled_timestamps),
            "total_frames_scanned": sampling.total_frames_scanned,
            "frame_coverage_ratio": sampling.frame_coverage_ratio,
            "temporal_span_coverage_ratio": sampling.temporal_span_coverage_ratio,
            "sampled_timestamps": [asdict(t) for t in sampling.sampled_timestamps],
            "unexamined_intervals": [asdict(g) for g in sampling.unexamined_intervals],
            "unsampled_regions_status": "UNKNOWN_UNSAMPLED",
        },
        "temporal_observations": [asdict(o) for o in temp_res.observations],
        "frame_evidence": [asdict(fe) for fe in st_res.frame_localizations],
        "candidate_segments": [asdict(seg) for seg in temp_res.candidate_segments],
        "watermark_evidence": {
            **st_res.watermark_summary,
            "per_frame": [asdict(w) for w in st_res.watermark_observations],
        },
        "runtime_capability": cap_rec,
        "conflicts": conflicts,
        "reconciliation": {
            "primary_decision": decision,
            "qualitative_uncertainty": uncertainty,
            "calibrated_video_score": None,
            "requires_human_review": review,
            "skipped_stages_imply_authenticity": False,
            "coverage_complete": sampling.frame_coverage_ratio >= 0.999,
            "abstained": abstained,
            "reasons": reasons,
        },
        "limitations": all_limitations,
    }
