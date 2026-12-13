# BMFF Parser & WebCodecs Demux Security Audit (`M09-T04`)

**Date:** 2026-12-13  
**Crate:** [`crates/cryptolens-video/`](../../crates/cryptolens-video) (`#![forbid(unsafe_code)]`)  

## 1. Architecture & Memory Safety Controls
- **Zero `unsafe` Code:** `#![forbid(unsafe_code)]` enforced at crate root (`crates/cryptolens-video/src/lib.rs`) alongside workspace lints denying `unwrap_used`, `expect_used`, and `panic`.
- **Boxes Audited:** `ftyp`, `mvhd`, `moov`, `trak`, `tkhd`, `mdia`, `mdhd`, `minf`, `hdlr`, `stbl`, `stsd` (including `VisualSampleEntry` -> `avcC` extradata extraction), `stts`, `ctts`, `stsc`, `stsz`, `stco`, `co64`, `stss`, `mdat`, `uuid` (C2PA `D8FEC3D6-1B0E-483C-9297-5828877EC481`), `moof`, and `sinf`.
- **Bounds & Overflow Protection (`VideoBoundsConfig`):**
  - `max_file_bytes` checked before walking and checked against declared `largesize` (`size == 1`).
  - Checked 64-bit box offset additions (`pos.checked_add(box_size_u64)`) and parent boundary confinement (`box_end_u64 <= range_end`).
  - Checked `u64` / `i128` timestamp math in `stts`/`ctts` and chunk cursor bounds (`end_off <= bytes.len()`).
  - Pre-allocation ceilings (`bounds.max_sample_table_entries`, `bounds.max_bmff_boxes`, `bounds.max_box_depth`) prevent single-header OOM bombs.

## 2. Property Testing & Fuzz Coverage
- `proptest` (`arbitrary_bytes_never_panic_bmff_inspector` in `crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs`) exercises BOTH `inspect_bmff_bytes` and `extract_mp4_webcodecs_demux_index` across random byte buffers up to `2,048` bytes.
- Real MP4 fixture test `real_mp4_fixture_yields_bounded_webcodecs_demux_index` verifies exact extraction on `sample_signed_research_160x120.mp4` (`6` samples, `avc1.64000a`, offset/size bounds) and clean rejection on half-file truncation.
- Linux continuous libFuzzer target added at [`fuzz/fuzz_targets/fuzz_bmff_parser.rs`](../../fuzz/fuzz_targets/fuzz_bmff_parser.rs) and enabled in [`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml) (`fuzz_bmff_parser`). Note: `cargo-fuzz` cannot execute natively on Windows MSVC and is verified via Ubuntu CI workflow (`fuzz.yml`).
