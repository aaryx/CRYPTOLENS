---
name: cryptolens-video-forensics
description: Use when analyzing MP4/MKV/MOV video containers, C2PA BMFF provenance, frame indexing, temporal consistency, transcoding robustness, or bounded video watermark/forensic sampling in CRYPTOLENS.
license: MIT
compatibility: Requires FFmpeg/FFprobe or Rust ISO-BMFF/video decoders locally; enforces bounded frame extraction.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: video-forensics
---

# CRYPTOLENS Video Forensics

Governs bounded video container inspection, temporal provenance/watermark aggregation, transcoding robustness, and frame-sampling limits.

## Scope Boundaries
- **In scope**: ISO-BMFF/MP4/MOV/WebM container & stream inspection, PTS/DTS timestamp & GOP structure analysis, bounded keyframe/windowed frame extraction, C2PA `c2pa.hash.bmff.*` / streaming considerations, VideoSeal / frame-level watermark temporal aggregation, temporal tampering consistency, transcoding degradation (H.264/H.265/VP9/AV1), and audio/video scope separation.
- **Out of scope**: Deep-fake audio/voice synthesis detection (explicitly separated unless dedicated audio scope is authorized), unbounded full-frame decoding of long videos, and image-only JPEG ELA (`cryptolens-image-forensics`).

## Required Prerequisites
- Strict extraction caps: `MAX_CONTAINER_BYTES`, `MAX_DURATION_SEC`, `MAX_EXTRACTED_FRAMES`, `MAX_FRAME_PIXELS`, `MAX_DECODE_TIME_MS`.
- Verified `ffmpeg`/`ffprobe` or pure-Rust container parser (`cryptolens-media-parser-security`).

## Step-by-Step Workflow
1. **Inspect container & streams safely**: Extract codec, container brand (`ftyp`), duration, frame rate (CFR vs VFR), rotation matrix, and audio/video track separation using bounded metadata inspection before decoding pixels.
2. **Check cryptographic video provenance**: Verify C2PA BMFF box exclusions (`mdat` vs `moov`/`uuid` boxes) and distinguish full-file vs. fragmented/fMP4 (`moof`/`mdat`) verification limits.
3. **Sample frames deterministically with bounds**: Use deterministic sampling (keyframes + uniform stride capped at `MAX_EXTRACTED_FRAMES`), recording exact frame index, PTS timestamp, and `pict_type` (`I/P/B`).
4. **Separate audio and video claims**: Analyze visual tracks independently from audio tracks; never extrapolate a visual watermark or visual tamper mask to assert audio authenticity (or vice versa).
5. **Aggregate temporal signals carefully**: For frame-level watermarks (e.g., VideoSeal) or passive frame detectors, report per-frame/per-window evidence alongside temporal coverage (`evaluated_frames / total_frames`) and inter-frame consistency, noting unsampled intervals explicitly.
6. **Account for codec & transcoding artifacts**: Separate GOP keyframe compression drops, B-frame motion estimation artifacts, and platform transcoding (720p/CRF28) from genuine temporal splicing or face-swapping.

## Security Considerations
- **Zip-bomb / infinite-loop MP4s**: Malicious `moov`/`stsz`/`ctts` sample tables claiming millions of frames from a tiny file can exhaust RAM/CPU if frame count isn't bounded before decoding.
- **Unexamined frame gaps**: Attackers can splice unwatermarked or manipulated frames between fixed sampling intervals if sampling stride is predictable and unsampled windows are reported as "verified".

## Common Failure Cases
- **Reporting sampled checks as full-video verification**: Sampling 10 frames of a 5-minute video and claiming the entire video is verified unmodified.
- **Codec rotation matrix ignored**: Analyzing unrotated coded pixels while player metadata rotates 90/180/270 degrees.
- **Audio/video conflation**: Claiming "Video Verified" when a legitimate video track was paired with an unverified or replaced audio track.

## Expected Output Format
- **Video Inspection Record**: `container_codec | duration_s | resolution_rotation | audio_video_tracks_separated | c2pa_bmff_status | sampled_frame_indices | sampling_coverage_pct | temporal_findings | transcoding_confounders | unsampled_gap_warning`

## Validation Requirements
- Test against valid MP4/C2PA fixtures, variable-frame-rate (VFR) videos, rotated mobile clips, and malformed `stsz`/infinite-box fuzz fixtures.

## Authoritative Reference Index
- Fernandez et al. (2024), *Video Seal: Open and Efficient Video Watermarking* (https://github.com/facebookresearch/videoseal).
- C2PA Technical Specification (BMFF Hashing & Video Provenance): https://spec.c2pa.org/
- FFmpeg / ISO/IEC 14496-12 (ISO Base Media File Format).

## Positive Activation Examples
- "Design bounded frame sampling and audio/video separation for inspecting a 1080p H.264 MP4."
- "Evaluate VideoSeal temporal aggregation across CRF 23 -> CRF 32 transcoding."

## Negative Activation Examples
- "Inspect a static PNG's zTXt decompression limits." -> Use `cryptolens-media-parser-security`.
- "Verify X.509 certificate revocation." -> Use `cryptolens-pki-trust-policy`.

## Cross-Skill Dependencies
- Requires: `cryptolens-media-parser-security`, `cryptolens-reproducibility`.
- Pairs with: `cryptolens-c2pa-provenance`, `cryptolens-watermarking`, `cryptolens-evidence-fusion`.
