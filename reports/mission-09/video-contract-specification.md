# Short-Video Support Contract (`M09-T03`)

**Contract Identifier:** `cryptolens.video.v1`  
**Implementation:** [`crates/cryptolens-video/src/contract.rs`](../../crates/cryptolens-video/src/contract.rs)  

## 1. Bounds Defaults (`VideoBoundsConfig`)
- **Container / Codec Target:** Monolithic ISO-BMFF MP4 (`isom`, `mp41`, `mp42`, `avc1`, `iso2`, `iso5`, `iso6`), single primary video track, H.264/AVC (`avc1` / `avc3`).
- **Safety Limits:** `max_file_bytes`, `max_width`, `max_height`, `max_total_pixels_per_frame`, `max_duration_secs`, `max_bmff_boxes`, `max_box_depth`, `max_sample_table_entries`, `allow_fragmented_mp4 = false`.
- **Encrypted / Fragmented / Unsupported Isolation:** Tracks containing `sinf` / `encv` / `encs`, `moof` fragments (`allow_fragmented_mp4 = false`), >1 video track, or non-H.264 codecs (`hev1`, etc.) return `VideoSupportStatus::Unsupported` rather than failing ambiguous crypto verification.

## 2. Typed Metadata Extracted (`VideoMetadataRecord`)
- Container brands, file `byte_len`, `asset_id` (`sha256:...`), `duration_secs`, `timescale`, oriented `width` x `height`, `tkhd` rotation (`0/90/180/270`), `codec_fourcc`, `nominal_fps`, `is_vfr` (via distinct `stts` deltas), `is_fragmented_moof`, `has_c2pa_uuid`, `sample_count`, `keyframe_indices` (`stss` 0-based), and explicit `limitations`.
