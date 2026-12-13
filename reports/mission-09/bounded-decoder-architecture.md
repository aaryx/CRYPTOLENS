# Bounded Streaming Video Decoder Architecture (`M09-T09`)

**Module:** [`src/cryptolens_ref/video/decoder.py`](../../src/cryptolens_ref/video/decoder.py)  

## 1. Streaming Execution & Resource Control
- `probe_video_stream`: Queries stream duration, dimensions, codec, rotation, VFR flag (`nb_frames` + average/nominal frame rates), and audio presence via bounded local `ffprobe` (`shell=False`, timeout `15.0s`) with OpenCV fallback.
- `stream_selected_frames`: Yields only requested `target_indices` wrapped in `DecodedFrame` objects with orientation normalization (`rotation_applied_deg` applied via `cv2.rotate`). Never materializes full decoded video tensors in RAM.
- Deterministic cleanup: Every caller wraps consumers in `try/finally` invoking `frame.release()` to drop NumPy buffers promptly; cooperative `cancel_check()` aborts cleanly between frames with `DECODER_CANCELLED`.

## 2. Adversarial Input Hardening
- Rejects remote or non-local URIs (`http://`, `https://`, `rtmp://`, `rtsp://`, `udp://`, `tcp://`, `concat:`, `subfile:`, `pipe:`) before inspecting files (`FORBIDDEN_URI_INPUT`, including Windows backslash normalization).
- Enforces file size, duration, width, height, and pixel product caps prior to decoding pixels (`FAILED_VIDEO_DIMENSION_BOUNDS`, `FAILED_VIDEO_FILE_SIZE_BOUNDS`).
