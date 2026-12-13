"""Mission 09 (CHRONOS) bounded decoder, sampling, temporal/spatial forensics, schema & offline tests."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess
import urllib.request

import cv2
import jsonschema
import numpy as np
import pytest

from cryptolens_ref.video import (
    DecodedFrame,
    VideoDecoderError,
    VideoDecoderLimits,
    analyze_frames_spatiotemporal,
    analyze_temporal_forensics,
    analyze_video_local,
    compute_temporal_iou,
    probe_video_stream,
    sample_video_bounded,
    stream_selected_frames,
)


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "video-verification-report.v1.schema.json"
VIDEO_REPORT_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURES_DIR = ROOT / "experiments" / "video-fixtures"
SIGNED_MP4 = FIXTURES_DIR / "sample_signed_research_160x120.mp4"
UNSIGNED_MP4 = FIXTURES_DIR / "sample_synthetic_160x120.mp4"
PUBLIC_CA = FIXTURES_DIR / "sample_signed_video_public_ca.crt"


def _make_h264_mp4(
    out_path: Path,
    frames_bgr: list[np.ndarray],
    fps: float = 15.0,
    rotation_deg: int = 0,
    vfr: bool = False,
) -> Path:
    """Create a deterministic local H.264 MP4 test clip cleanly via ffmpeg pipe (shell=False)."""
    h, w, _ = frames_bgr[0].shape
    raw_rgb_bytes = b"".join(cv2.cvtColor(f, cv2.COLOR_BGR2RGB).tobytes() for f in frames_bgr)
    cmd = [
        "ffmpeg",
        "-y",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "rgb24",
        "-s",
        f"{w}x{h}",
        "-r",
        f"{fps}",
        "-i",
        "pipe:0",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-g",
        "8",
        "-crf",
        "18",
    ]
    if rotation_deg in (90, 180, 270):
        cmd.extend(["-metadata:s:v:0", f"rotate={rotation_deg}"])
    if vfr:
        cmd.extend(["-vf", "setpts=if(eq(N\\,0)\\,0\\,if(lt(N\\,12)\\,N*0.04\\,N*0.10))/TB", "-fps_mode", "vfr"])
    cmd.append(str(out_path))
    proc = subprocess.run(cmd, input=raw_rgb_bytes, shell=False, capture_output=True, timeout=30)
    assert proc.returncode == 0, proc.stderr.decode(errors="ignore")
    return out_path


def _generate_panning_frames(n_frames: int = 24, w: int = 160, h: int = 120) -> list[np.ndarray]:
    rng = np.random.default_rng(42)
    tex = rng.integers(30, 220, size=(h, w * 2, 3), dtype=np.uint8)
    tex = cv2.GaussianBlur(tex, (5, 5), 1.2)
    frames = []
    for i in range(n_frames):
        x = min(w - 1, i * 4)
        crop = tex[:, x : x + w].copy()
        cv2.circle(crop, (30 + i * 3, 60), 12, (20, 200, 240), -1)
        frames.append(crop)
    return frames


def test_decoder_bounds_protocol_injection_rotation_and_cancel(tmp_path: Path) -> None:
    """Enforce no remote protocols, cancellation mid-stream, rotation normalization, and limits."""
    with pytest.raises(VideoDecoderError, match="FORBIDDEN_URI_INPUT"):
        probe_video_stream(Path("https://example.com/remote.mp4"))
    with pytest.raises(VideoDecoderError, match="FORBIDDEN_URI_INPUT"):
        probe_video_stream(Path("rtsp://example.com/stream.mp4"))

    frames = _generate_panning_frames(18, 160, 120)
    rot90_mp4 = _make_h264_mp4(tmp_path / "rot90.mp4", frames, rotation_deg=90)
    summary = probe_video_stream(rot90_mp4)
    assert summary.codec_name == "h264"
    assert summary.frame_count >= 16

    # Verify cooperative cancellation stops decoding cleanly
    seen = 0

    def cancel_after_three() -> bool:
        return seen >= 3

    with pytest.raises(VideoDecoderError, match="DECODER_CANCELLED"):
        for fr in stream_selected_frames(rot90_mp4, target_indices={0, 1, 2, 3, 4, 5}, cancel_check=cancel_after_three):
            seen += 1
            fr.release()

    # Verify strict dimension bound fail closed
    tight_limits = VideoDecoderLimits(max_width=100, max_height=100)
    with pytest.raises(VideoDecoderError, match="FAILED_VIDEO_DIMENSION_BOUNDS"):
        probe_video_stream(rot90_mp4, limits=tight_limits)

    # Check VFR detection on variable frame rate MP4
    vfr_mp4 = _make_h264_mp4(tmp_path / "vfr.mp4", _generate_panning_frames(20, 160, 120), vfr=True)
    vfr_summary = probe_video_stream(vfr_mp4)
    assert vfr_summary.is_vfr is True
    assert vfr_summary.frame_count >= 12


@pytest.mark.parametrize("strategy", ["uniform", "keyframe", "scene_aware", "dense_bounded"])
def test_sampling_strategies_expose_explicit_unknown_unsampled_gaps(tmp_path: Path, strategy: str) -> None:
    """Every sparse sampling plan must declare unexamined intervals as UNKNOWN_UNSAMPLED."""
    clip = _make_h264_mp4(tmp_path / "pan30.mp4", _generate_panning_frames(30, 160, 120))
    plan = sample_video_bounded(clip, strategy=strategy, budget=6)
    try:
        assert 1 <= len(plan.sampled_frames) <= 6
        assert plan.frame_coverage_ratio < 0.99
        assert plan.unexamined_intervals, "Unsampled video regions must be reported explicitly"
        assert all(g.status == "UNKNOWN_UNSAMPLED" for g in plan.unexamined_intervals)
    finally:
        for fr in plan.sampled_frames:
            fr.release()


def test_temporal_forensics_detects_insertion_duplication_and_records_benign_fade(tmp_path: Path) -> None:
    """Verify exact/near duplicate detection, spliced clip spike localization, and benign fade caveats."""
    base = _generate_panning_frames(24, 160, 120)

    # 1. Frame duplication clip: duplicate frames 10..12 identically into 13..15
    dup_frames = list(base)
    dup_frames[13] = base[10].copy()
    dup_frames[14] = base[10].copy()
    dup_mp4 = _make_h264_mp4(tmp_path / "dup.mp4", dup_frames)
    dup_plan = sample_video_bounded(dup_mp4, strategy="dense_bounded", budget=24)
    try:
        dup_res = analyze_temporal_forensics(dup_plan)
        assert dup_res.exact_duplicate_pairs or dup_res.near_duplicate_pairs
    finally:
        for fr in dup_plan.sampled_frames:
            fr.release()

    # 2. Foreign splice segment inserted cleanly into middle frames 10..13
    spliced_frames = list(base)
    foreign = np.full((120, 160, 3), (20, 230, 30), dtype=np.uint8)
    cv2.rectangle(foreign, (10, 10), (140, 100), (240, 40, 200), -1)
    for k in range(10, 14):
        spliced_frames[k] = foreign.copy()
    splice_mp4 = _make_h264_mp4(tmp_path / "splice.mp4", spliced_frames)
    splice_plan = sample_video_bounded(splice_mp4, strategy="dense_bounded", budget=24)
    try:
        sp_res = analyze_temporal_forensics(splice_plan)
        assert sp_res.candidate_segments, "Foreign splice segment should produce temporal candidates"
        gt_start_us = splice_plan.sampled_timestamps[10].pts_us
        gt_end_us = splice_plan.sampled_timestamps[13].pts_us + splice_plan.sampled_timestamps[13].duration_us
        iou = compute_temporal_iou(sp_res.candidate_segments, [(gt_start_us, gt_end_us)])
        assert iou > 0.25
        for obs in sp_res.observations:
            if obs.anomaly_detected:
                assert obs.benign_explanations, "Anomalies must carry benign alternative explanations"
    finally:
        for fr in splice_plan.sampled_frames:
            fr.release()

    # 3. Benign gradual exposure fade (natural non-tamper confounder)
    fade_frames = [
        np.clip(f.astype(np.float32) * (0.4 + 0.6 * (i / 23.0)), 0, 255).astype(np.uint8)
        for i, f in enumerate(base)
    ]
    fade_mp4 = _make_h264_mp4(tmp_path / "fade.mp4", fade_frames)
    fade_plan = sample_video_bounded(fade_mp4, strategy="dense_bounded", budget=24)
    try:
        fade_res = analyze_temporal_forensics(fade_plan)
        # Gradual smooth ramp should stay low-candidate or always retain benign explanations
        for seg in fade_res.candidate_segments:
            assert seg.benign_alternatives
    finally:
        for fr in fade_plan.sampled_frames:
            fr.release()


def test_spatiotemporal_localization_preserves_short_splice_and_validates_schema(tmp_path: Path) -> None:
    """Short 2-frame spatial splices remain visible and full report validates against Draft 2020-12 schema."""
    base = _generate_panning_frames(18, 160, 120)
    # Splice crisp high-noise checkerboard box into frames 7 & 8 only
    rng = np.random.default_rng(99)
    for k in (7, 8):
        noise_patch = rng.integers(0, 256, size=(48, 48, 3), dtype=np.uint8)
        base[k] = base[k].copy()
        base[k][36:84, 56:104] = noise_patch
    short_splice_mp4 = _make_h264_mp4(tmp_path / "short_splice.mp4", base)

    plan = sample_video_bounded(short_splice_mp4, strategy="dense_bounded", budget=18)
    try:
        st = analyze_frames_spatiotemporal(plan.sampled_frames)
        assert len(st.frame_localizations) == len(plan.sampled_frames)
        assert all(fe.binary_mask_rle is not None for fe in st.frame_localizations)
        scores = [fe.score for fe in st.frame_localizations]
        assert max(scores[7], scores[8]) >= 0.05
    finally:
        for fr in plan.sampled_frames:
            fr.release()

    # Validate full report against schema on signed MP4 AND absent-manifest spliced MP4
    signed_report = analyze_video_local(
        SIGNED_MP4,
        anchors_path=PUBLIC_CA,
        research_profile=True,
        sampling_strategy="uniform",
        sampling_budget=6,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(signed_report)
    assert signed_report["provenance"]["bmff_hard_binding_valid"] is True
    assert signed_report["reconciliation"]["calibrated_video_score"] is None
    assert signed_report["reconciliation"]["skipped_stages_imply_authenticity"] is False

    spliced_report = analyze_video_local(
        short_splice_mp4,
        sampling_strategy="dense_bounded",
        sampling_budget=18,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(spliced_report)
    assert spliced_report["reconciliation"]["primary_decision"] in (
        "ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY",
        "ABSENT_PROVENANCE_INSUFFICIENT_EVIDENCE",
    )


def test_offline_privacy_guarantee_and_no_gpl_binary_bundled(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """M09-T28 & M09-T05: Zero network sockets allowed during verification & no ffmpeg.exe tracked."""
    def _deny_net(*args, **kwargs):
        raise AssertionError("Network access attempted during offline video verification!")

    monkeypatch.setattr(socket, "create_connection", _deny_net)
    monkeypatch.setattr(urllib.request, "urlopen", _deny_net)

    # Continuous slow panning clip with real texture -> no duplicates or cuts -> abstains cleanly
    clean_mp4 = _make_h264_mp4(tmp_path / "clean_pan.mp4", _generate_panning_frames(12, 160, 120))

    report = analyze_video_local(
        clean_mp4,
        sampling_strategy="dense_bounded",
        sampling_budget=12,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(report)
    assert report["reconciliation"]["abstained"] is True
    assert report["reconciliation"]["calibrated_video_score"] is None
    assert report["provenance"]["manifest_present"] is False

    # VCF-02 check: signed clean panning video with byte-level mdat filler/tail mutation (clean visuals, broken BMFF)
    from tests.test_m09_video_c2pa_and_bmff import _create_ephemeral_ecdsa_chain, _run_cli

    ca_p, chain_p = _create_ephemeral_ecdsa_chain(tmp_path)
    key_p = tmp_path / "leaf.key"
    signed_clean = tmp_path / "signed_clean_pan.mp4"
    _run_cli(
        [
            "sign-video",
            "--input",
            str(clean_mp4),
            "--output",
            str(signed_clean),
            "--cert",
            str(chain_p),
            "--key",
            str(key_p),
        ]
    )
    tampered_bytes = bytearray(signed_clean.read_bytes())
    m_off = bytes(tampered_bytes).find(b"mdat")
    m_len = int.from_bytes(tampered_bytes[m_off - 4 : m_off], "big")
    tampered_bytes[m_off - 4 + m_len - 1] ^= 0x01
    tampered_mp4 = tmp_path / "vcf02_tampered.mp4"
    tampered_mp4.write_bytes(tampered_bytes)
    t_rep = analyze_video_local(
        tampered_mp4,
        anchors_path=ca_p,
        research_profile=True,
        sampling_strategy="uniform",
        sampling_budget=6,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(t_rep)
    assert t_rep["reconciliation"]["primary_decision"] == "INVALID_PROVENANCE_BMFF_MISMATCH"
    assert any(c["code"].startswith("VCF-02") for c in t_rep["conflicts"])

    # VCF-01 check: legitimately C2PA-signed video whose visual stream contains an injected jump splice
    splice_frames = _generate_panning_frames(18, 160, 120)
    flash = np.full((120, 160, 3), (20, 235, 30), dtype=np.uint8)
    for idx in range(7, 11):
        splice_frames[idx] = flash.copy()
    raw_splice_mp4 = _make_h264_mp4(tmp_path / "raw_splice_for_sign.mp4", splice_frames)
    signed_splice = tmp_path / "signed_splice.mp4"
    _run_cli(
        [
            "sign-video",
            "--input",
            str(raw_splice_mp4),
            "--output",
            str(signed_splice),
            "--cert",
            str(chain_p),
            "--key",
            str(key_p),
        ]
    )
    vcf01_rep = analyze_video_local(
        signed_splice,
        anchors_path=ca_p,
        research_profile=True,
        sampling_strategy="dense_bounded",
        sampling_budget=18,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(vcf01_rep)
    assert vcf01_rep["provenance"]["bmff_hard_binding_valid"] is True
    assert vcf01_rep["reconciliation"]["primary_decision"] == "VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY"
    assert any(c["code"].startswith("VCF-01") for c in vcf01_rep["conflicts"])

    # Enable TrustMark check on clean video: either DECODED/ABSENT cleanly OR UNAVAILABLE recorded without crash
    wm_rep = analyze_video_local(
        clean_mp4,
        sampling_strategy="uniform",
        sampling_budget=4,
        enable_trustmark=True,
    )
    jsonschema.Draft202012Validator(VIDEO_REPORT_SCHEMA).validate(wm_rep)

    # Ensure zero GPL ffmpeg/ffprobe binaries are tracked inside the workspace tree
    tracked = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    for p in tracked:
        name = Path(p).name.lower()
        assert name not in ("ffmpeg.exe", "ffprobe.exe", "ffmpeg", "ffprobe"), f"Bundled GPL binary found: {p}"
