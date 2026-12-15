"""M09-T05 / M09-T09: Bounded streaming video decoder & container probe abstraction.

Security & Licensing Invariants:
- Never invokes a shell (`shell=False`), never accepts network/URL inputs (`file://`, `http://`, `rtmp://`).
- Never bundles GPLv3 FFmpeg binaries; invokes system `ffprobe`/`ffmpeg` strictly with fixed arguments,
  `-protocol_whitelist file`, timeouts, and bounded output sizes when available.
- Never materializes an unbounded all-frames list in memory; yields bounded oriented `DecodedFrame` objects
  one by one with deterministic `try/finally` disposal on cancellation or error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Callable, Iterator

import cv2
import numpy as np


FORBIDDEN_URI_PREFIXES = ("http:/", "https:/", "rtmp:/", "rtsp:/", "udp:/", "tcp:/", "file:/", "concat:", "subfile:", "pipe:")


class VideoDecoderError(RuntimeError):
    """Structured bounded video decoder failure."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class VideoDecoderLimits:
    max_file_bytes: int = 64 * 1024 * 1024
    max_duration_secs: float = 60.0
    max_width: int = 3840
    max_height: int = 2160
    max_decoded_pixels_per_frame: int = 3840 * 2160
    max_frames_to_decode: int = 90
    subprocess_timeout_secs: float = 15.0


@dataclass(frozen=True)
class ProbeStreamSummary:
    format_name: str
    codec_name: str
    duration_secs: float
    width: int
    height: int
    rotation_deg: int
    frame_count: int
    nominal_fps: float
    is_vfr: bool
    has_audio: bool
    backend_used: str


@dataclass
class DecodedFrame:
    frame_index: int
    pts_us: int
    dts_us: int | None
    duration_us: int
    width: int
    height: int
    rotation_applied_deg: int
    pixel_format: str
    decode_status: str
    rgb_u8: np.ndarray
    is_keyframe: bool = False

    def release(self) -> None:
        """Drop frame buffer reference explicitly."""
        self.rgb_u8 = np.empty((0, 0, 3), dtype=np.uint8)


def _validate_local_video_path(path: Path, limits: VideoDecoderLimits) -> Path:
    raw_str = str(path)
    lower = raw_str.strip().lower().replace("\\", "/")
    if any(lower.startswith(pref) or pref in lower for pref in FORBIDDEN_URI_PREFIXES):
        raise VideoDecoderError("FORBIDDEN_URI_INPUT", f"Network or protocol URI rejected: {raw_str!r}")
    if path.is_symlink():
        raise VideoDecoderError("SYMLINK_INPUT_REJECTED", f"Symlink video path rejected: {raw_str!r}")
    resolved = path.resolve()
    if resolved.is_symlink() or not resolved.exists() or not resolved.is_file():
        raise VideoDecoderError("VIDEO_NOT_FOUND", f"Missing local video file: {resolved}")
    size = resolved.stat().st_size
    if size <= 0 or size > limits.max_file_bytes:
        raise VideoDecoderError(
            "FAILED_VIDEO_FILE_SIZE_BOUNDS",
            f"Video size {size} bytes outside 1..={limits.max_file_bytes}",
        )
    return resolved


def _normalize_rotation(rot: int) -> int:
    r = rot % 360
    if r < 0:
        r += 360
    if r in (90, 180, 270):
        return r
    return 0


def _apply_rotation_rgb(rgb: np.ndarray, rotation_deg: int) -> np.ndarray:
    r = _normalize_rotation(rotation_deg)
    if r == 90:
        return cv2.rotate(rgb, cv2.ROTATE_90_CLOCKWISE)
    if r == 180:
        return cv2.rotate(rgb, cv2.ROTATE_180)
    if r == 270:
        return cv2.rotate(rgb, cv2.ROTATE_90_COUNTERCLOCKWISE)
    return rgb


def _parse_frac_fps(raw: str | None) -> float:
    if not raw or raw == "0/0":
        return 0.0
    if "/" in raw:
        num, den = raw.split("/", 1)
        d = float(den)
        return float(num) / d if d > 0 else 0.0
    return float(raw)


def probe_video_stream(path: Path, limits: VideoDecoderLimits | None = None) -> ProbeStreamSummary:
    """Inspect local video container via bounded `ffprobe` (fallback OpenCV) strictly offline."""
    lim = limits or VideoDecoderLimits()
    vpath = _validate_local_video_path(path, lim)

    ffprobe_exe = shutil.which("ffprobe")
    if ffprobe_exe:
        cmd = [
            ffprobe_exe,
            "-hide_banner",
            "-v",
            "error",
            "-protocol_whitelist",
            "file",
            "-show_entries",
            "format=format_name,duration:stream=index,codec_type,codec_name,width,height,r_frame_rate,avg_frame_rate,nb_frames,side_data_list:stream_tags=rotate",
            "-of",
            "json",
            str(vpath),
        ]
        safe_env = {
            k: os.environ[k]
            for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME")
            if k in os.environ
        }
        safe_env["LC_ALL"] = "C"
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                env=safe_env,
                capture_output=True,
                text=True,
                timeout=lim.subprocess_timeout_secs,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                streams = data.get("streams", [])
                v_streams = [s for s in streams if s.get("codec_type") == "video"]
                a_streams = [s for s in streams if s.get("codec_type") == "audio"]
                if not v_streams:
                    raise VideoDecoderError("UNSUPPORTED_NO_VIDEO_TRACK", "No video stream present")
                if len(v_streams) > 1:
                    raise VideoDecoderError("UNSUPPORTED_MULTI_VIDEO_TRACKS", f"{len(v_streams)} video streams present")
                vs = v_streams[0]
                w = int(vs.get("width") or 0)
                h = int(vs.get("height") or 0)
                if w <= 0 or h <= 0 or w > lim.max_width or h > lim.max_height or (w * h) > lim.max_decoded_pixels_per_frame:
                    raise VideoDecoderError("FAILED_VIDEO_DIMENSION_BOUNDS", f"{w}x{h} violates bounds")
                dur = float(data.get("format", {}).get("duration") or vs.get("duration") or 0.0)
                if dur <= 0.0 or dur > lim.max_duration_secs:
                    raise VideoDecoderError("FAILED_VIDEO_DURATION_BOUNDS", f"duration={dur:.3f}s out of bounds")
                rot = int(vs.get("tags", {}).get("rotate") or 0)
                for sd in vs.get("side_data_list", []) or []:
                    if "rotation" in sd:
                        rot = -int(round(float(sd["rotation"])))
                r_fps = _parse_frac_fps(vs.get("r_frame_rate"))
                avg_fps = _parse_frac_fps(vs.get("avg_frame_rate"))
                is_vfr = r_fps > 0 and avg_fps > 0 and abs(r_fps - avg_fps) > 0.25
                nb = int(vs.get("nb_frames") or 0)
                if nb <= 0 and avg_fps > 0:
                    nb = max(1, int(round(dur * avg_fps)))
                return ProbeStreamSummary(
                    format_name=str(data.get("format", {}).get("format_name", "unknown")),
                    codec_name=str(vs.get("codec_name", "unknown")),
                    duration_secs=round(dur, 6),
                    width=w,
                    height=h,
                    rotation_deg=_normalize_rotation(rot),
                    frame_count=nb,
                    nominal_fps=round(avg_fps or r_fps, 3),
                    is_vfr=is_vfr,
                    has_audio=len(a_streams) > 0,
                    backend_used="ffprobe_subprocess_nosh",
                )
        except subprocess.TimeoutExpired as exc:
            raise VideoDecoderError("DECODER_PROBE_TIMEOUT", f"ffprobe exceeded {lim.subprocess_timeout_secs}s") from exc

    # Fallback OpenCV VideoCapture bounded inspect
    cap = cv2.VideoCapture(str(vpath))
    try:
        if not cap.isOpened():
            raise VideoDecoderError("DECODER_OPEN_FAILED", f"Could not open video: {vpath.name}")
        w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
        fc = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        dur = (fc / fps) if (fps > 0 and fc > 0) else 0.0
        if w <= 0 or h <= 0 or w > lim.max_width or h > lim.max_height or (w * h) > lim.max_decoded_pixels_per_frame:
            raise VideoDecoderError("FAILED_VIDEO_DIMENSION_BOUNDS", f"{w}x{h} violates bounds")
        if dur <= 0.0 or dur > lim.max_duration_secs:
            raise VideoDecoderError("FAILED_VIDEO_DURATION_BOUNDS", f"duration={dur:.3f}s out of bounds")
        return ProbeStreamSummary(
            format_name="opencv_demux",
            codec_name="unknown",
            duration_secs=round(dur, 6),
            width=w,
            height=h,
            rotation_deg=0,
            frame_count=fc,
            nominal_fps=round(fps, 3),
            is_vfr=False,
            has_audio=False,
            backend_used="opencv_videocapture",
        )
    finally:
        cap.release()


def stream_selected_frames(
    path: Path,
    *,
    target_indices: set[int] | None = None,
    keyframe_indices: set[int] | None = None,
    limits: VideoDecoderLimits | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> Iterator[DecodedFrame]:
    """Stream selected decoded frames one-by-one without loading the full video into RAM."""
    lim = limits or VideoDecoderLimits()
    summary = probe_video_stream(path, lim)
    vpath = _validate_local_video_path(path, lim)

    cap = cv2.VideoCapture(str(vpath))
    if not cap.isOpened():
        raise VideoDecoderError("DECODER_OPEN_FAILED", f"Failed to open {vpath.name}")

    yielded = 0
    idx = 0
    prev_pts_us: int | None = None
    fallback_step_us = int(round(1_000_000.0 / summary.nominal_fps)) if summary.nominal_fps > 0 else 33_333
    kf_set = keyframe_indices or set()

    try:
        while True:
            if cancel_check is not None and cancel_check():
                raise VideoDecoderError("DECODER_CANCELLED", "Streaming decode cancelled cleanly by caller")
            if yielded >= lim.max_frames_to_decode:
                break
            if target_indices is not None and yielded >= len(target_indices):
                break
            if target_indices is not None and target_indices and idx > max(target_indices):
                break

            ret, bgr = cap.read()
            if not ret or bgr is None:
                break

            pos_msec = float(cap.get(cv2.CAP_PROP_POS_MSEC) or 0.0)
            pts_us = int(round(pos_msec * 1000.0)) if pos_msec > 0.0 else idx * fallback_step_us
            if prev_pts_us is not None and pts_us <= prev_pts_us and idx > 0:
                pts_us = prev_pts_us + fallback_step_us
            dur_us = fallback_step_us if prev_pts_us is None else max(1, pts_us - prev_pts_us)
            prev_pts_us = pts_us

            if target_indices is None or idx in target_indices:
                rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
                if summary.rotation_deg != 0:
                    rgb = _apply_rotation_rgb(rgb, summary.rotation_deg)
                oh, ow = int(rgb.shape[0]), int(rgb.shape[1])
                if ow * oh > lim.max_decoded_pixels_per_frame:
                    raise VideoDecoderError("FAILED_FRAME_PIXEL_BOUNDS", f"Oriented frame {ow}x{oh} exceeds cap")
                yielded += 1
                yield DecodedFrame(
                    frame_index=idx,
                    pts_us=pts_us,
                    dts_us=pts_us,
                    duration_us=dur_us,
                    width=ow,
                    height=oh,
                    rotation_applied_deg=summary.rotation_deg,
                    pixel_format="RGB8",
                    decode_status="DECODED_OK",
                    rgb_u8=np.ascontiguousarray(rgb),
                    is_keyframe=(idx in kf_set) or (idx == 0),
                )
            idx += 1
    finally:
        cap.release()


def compute_frame_rgba8_sha256(rgb_u8: np.ndarray) -> str:
    """Canonical SHA-256 hex digest over opaque RGBA8 representation (matches Rust spatial/temporal)."""
    h, w = int(rgb_u8.shape[0]), int(rgb_u8.shape[1])
    rgba = np.empty((h, w, 4), dtype=np.uint8)
    rgba[:, :, :3] = rgb_u8
    rgba[:, :, 3] = 255
    return "sha256:" + hashlib.sha256(rgba.tobytes()).hexdigest()
