# Forensic Preprocessing and Coordinate Alignment Profile v1 (`FORENSIC_CANON_V1`)

**Version:** `1.0.0` (`FORENSIC_CANON_V1`)  
**Subsystem:** `M05-T07` — CRYPTOLENS Passive Forensics (`src/cryptolens_ref/forensics/preprocessing.py`)

---

## 1. Purpose and Scope

Passive forensic localization models (`TruFor`, `SAFIRE`, and classical analyzers `ELA`, `NoiseResidual`, `JpegBlock`, `LocalFrequency`, `CopyMoveORB`) operate on **decoded pixel grids** rather than arbitrary encoded file streams. Unlike cryptographic Merkle commitments (`M03`), passive forensic models are frequently executed on:
- EXIF-oriented captures (`Orientation` tags `1..8`),
- odd or non-multiple-of-8 image dimensions,
- very large captures exceeding RAM/VRAM limits or requiring padding/resizing/tiling, and
- RGBA PNGs containing transparency metadata.

If the coordinate mapping between raw decoded pixels, oriented image space, model input tensor, raw model output resolution, and returned anomaly/reliability overlay coordinates is implicit or lossy, tampered regions shift relative to the displayed image and cannot be audibly inspected or measured against pixel ground-truth masks.

`FORENSIC_CANON_V1` enforces:
1. **Bounded pre-decode validation** (file size, container signature, decoded width/height, total pixels, estimated RGBA buffer allocation).
2. **Explicit EXIF orientation canonicalization** (`ImageOps.exif_transpose` equivalent over exact tags `1..8`, recording the applied dihedral transform and both pre-orientation and post-orientation dimensions).
3. **Explicit color channel handling** (`L` / `P` / `RGB` / `RGBA` -> canonical `uint8` `RGB` `(H, W, 3)` with separate preservation of whether alpha flattening occurred).
4. **Exact invertible coordinate transforms** between `oriented` space (`H_o x W_o`), `model_input` space (`H_m x W_m`), `raw_output` space (`H_out x W_out`), and caller/original display space (`H_orig x W_orig`).
5. **Explicit distinction** between **native output resolution** (`output_shape`) and **upsampled/remapped map resolution** (`mapped_shape`, bilinear for continuous probabilities/logits, nearest-neighbor for binary/state masks).
6. **Non-destructive pad stripping** when letterboxing/padding is required so border pixels are mapped only from valid image content rather than synthetic border padding.

---

## 2. Resource Limits and Pre-Decode Guards

Default `PreprocessLimits`:
- `max_encoded_bytes`: `32 * 1024 * 1024` (32 MiB)
- `max_width`: `8192` px
- `max_height`: `8192` px
- `max_pixels`: `16_777_216` (16 MP, preventing DecompressionBomb OOM on 8 GB hosts)
- `max_decoded_bytes`: `max_pixels * 4` (`67_108_864` bytes for RGBA / intermediate `float32` guard)
- `max_inference_pixels` (per single non-tiled learned forward pass): `1_572_864` (~`1280 x 1228`) unless `tiling` or `letterbox` is selected; above `max_direct_side = 1536`, large images default to `tiled` or `letterbox` rather than failing silently.

Resource limit violations raise `ForensicResourceError` (`status = "ANALYSIS_FAILED"` / `"UNSUPPORTED"`, `failure_reason` explicitly structured) rather than crashing or returning fake `"AUTHENTIC"` / zero anomaly scores.

---

## 3. Canonical Color and Metadata Rules

| Input Mode | Handling | Transparency Flag | Notes |
|---|---|---|---|
| `RGB` (8-bit) | Direct copy `[H, W, 3] uint8` | `had_alpha = False` | Preferred native path |
| `RGBA` / `LA` / `PA` | Composite over deterministic `128,128,128` mid-gray or extract RGB channels? Spec default: composite RGBA over `(0, 0, 0)` black OR warn `alpha_flattened=True` (`composite_rgb` preserves visible premultiplied content; CRYPTOLENS records `had_alpha=True` and warns that hidden RGB beneath `alpha=0` may be altered). Wait: we extract **strict RGB compositing over black `(0,0,0)`** AND inspect/record `non_trivial_alpha` so fully transparent regions cannot trigger false confidence without warning. | `had_alpha = True` | Alpha compositing warning emitted |
| `L` (grayscale) | Replicated `(L, L, L)` into 3 channels | `was_grayscale = True` | Explicit warning: cross-channel CFA/noise assumptions weakened |
| Animated (`n_frames > 1`) | Rejected (`UNSUPPORTED_MULTIFRAME`) | N/A | Temporal forensics out of passive image scope |
| ICC Profile | Recorded as metadata flag (`has_icc_profile`), **not** color-managed in `FORENSIC_CANON_V1` unless explicitly enabled | N/A | Avoids silent re-quantization before Noiseprint/DCT analysis |

**Recompression Prohibition:** Passive forensic preprocessing MUST NEVER re-encode JPEG/PNG bytes before passing pixels to `NoiseResidual`, `LocalFrequency`, or neural models (only `ElaAnalyzer` intentionally performs controlled in-memory Q=90 JPEG recompression inside its analyzer).

---

## 4. EXIF Orientation Inverse Mapping (`Tag 1..8`)

EXIF `Orientation` (`0x0112`) is applied via PIL `ImageOps.exif_transpose` semantics and stored as `exif_orientation: int` (`1..8`, defaulting to `1` if absent or unreadable):

| Tag | Forward Transform (`orig -> oriented`) | Inverse (`oriented -> orig`) | Dimensions Swap? |
|---|---|---|---|
| `1` | Identity | Identity | No |
| `2` | Flip left-right (`x' = W-1-x`) | Flip left-right | No |
| `3` | Rotate 180 deg (`y' = H-1-y, x' = W-1-x`) | Rotate 180 deg | No |
| `4` | Flip top-bottom (`y' = H-1-y`) | Flip top-bottom | No |
| `5` | Transpose (`swap x,y`) | Transpose | Yes (`W_o=H, H_o=W`) |
| `6` | Rotate 270 CCW / 90 CW (`x'=H-1-y, y'=x`) | Rotate 90 CCW / 270 CW | Yes (`W_o=H, H_o=W`) |
| `7` | Transverse (`x'=H-1-y, y'=W-1-x`) | Transverse | Yes (`W_o=H, H_o=W`) |
| `8` | Rotate 90 CCW / 270 CW (`x'=y, y'=W-1-x`) | Rotate 270 CCW / 90 CW | Yes (`W_o=H, H_o=W`) |

Any coordinate `(y_orig, x_orig)` or bounding box `[x0, y0, x1, y1]` in caller display space (EXIF-applied viewer space vs raw stored sensor pixel space) is tracked explicitly:
- **Viewer / Oriented space** is the canonical reference frame for localization masks, overlays, and bounding boxes because users, browsers, and datasets (`ground_truth_mask` visually aligned) inspect EXIF-oriented images.
- When mapping back to **raw stored sensor order** is explicitly requested (`unapply_exif_to_map`), `invert_exif_transform(map_oriented, exif_orientation)` restores exact sensor coordinates `(H_raw, W_raw)`.

---

## 5. Model Layout Modes (`FORENSIC_CANON_V1`)

1. **`direct_multiple_pad`**:
   - Keeps native pixel spacing `1:1` (critical for Noiseprint++ / TruFor because interpolation destroys camera noise residuals and CFA periodicity).
   - Pads bottom and right edges minimally (`pad_bottom = (align - H % align) % align`, `pad_right = (align - W % align) % align`) using symmetric/reflect (`np.pad(..., mode="reflect")` or edge repeat when dim < 2; zero-pad forbidden for Noiseprint edges? Note: for TruFor SegFormer `align=32` or `8`, upstream TruFor accepts arbitrary H,W >= 8 or pads mod 8/32; using `reflect` padding keeps edge noise residuals continuous while strictly cropping `[0:H, 0:W]` off the output map so zero padded pixels ever leak into metrics or overlays).
2. **`aspect_letterbox`**:
   - Required by fixed-square encoders (e.g., `SAFIRE` `1024 x 1024` ViT-B).
   - Scales uniformly by `s = min(target_h / H_o, target_w / W_o)` -> resized valid region `(H_r, W_r)` top-left anchored, right/bottom padded to `(target_h, target_w)` with `(0, 0, 0)`.
   - On output remapping: first crop `(out_h_valid, out_w_valid) = round/scale(H_r, W_r)`, then resize strictly the valid crop to `(H_o, W_o)`. **Padding rows/columns are never interpolated into boundary pixels.**
3. **`tiled_overlap`**:
   - Used when `max(H_o, W_o) > max_direct_side` (`e.g. > 1024 px`) to stay within 4 GB VRAM / 8 GB RAM.
   - Splits `oriented` image into overlapping `(tile_size x tile_size)` tiles with `overlap >= 64 px` using Hann/linear feather blending over valid interior weights so tile borders have smooth probability continuity while tracking `valid_pixel_count == 1` everywhere.

---

## 6. Resolution Integrity Invariant

Every forensic output artifact carries both:
- `native_output_shape: [H_out, W_out]` (the actual spatial grid emitted by the model or block analyzer), and
- `aligned_shape: [H_o, W_o]` (the oriented target canvas), and
- `upsampled_for_alignment: bool` (`True` if `native_output_shape != aligned_shape`).

Block-level classical analyzers (e.g., `16 x 16` NoiseResidual or `32 x 32` JpegBlock) MUST NOT report block grids as native per-pixel forensic certainty without setting `upsampled_for_alignment = True` and recording `native_output_shape`.
