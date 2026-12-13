# Fuzzing & Property-Based Coverage Report (`M09-T27`)

**Date:** 2026-12-13  

## 1. Implemented Fuzz Targets & Property Suites
- **Continuous Linux LibFuzzer Target:** [`fuzz/fuzz_targets/fuzz_bmff_parser.rs`](../../fuzz/fuzz_targets/fuzz_bmff_parser.rs) registered in [`fuzz/Cargo.toml`](../../fuzz/Cargo.toml) and `.github/workflows/fuzz.yml` (`fuzz_bmff_parser`, exercising both `inspect_bmff_bytes` and `extract_mp4_webcodecs_demux_index`).
- **Workspace Property-Based Testing (`proptest`):**
  - `arbitrary_bytes_never_panic_bmff_inspector` in [`crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs`](../../crates/cryptolens-video/tests/video_bmff_and_temporal_tests.rs) fuzzes arbitrary `0..2048`-byte buffers across both `inspect_bmff_bytes` and `extract_mp4_webcodecs_demux_index`.
  - Malformed/resource-limit regressions cover `u64::MAX` largesize, nested zero-size boxes, truncated sample tables, encrypted `sinf`/`encv`, `moof` fragmentation, multi-track video, `hev1` unsupported codec, and real signed MP4 demux extraction.

## 2. Environment Disclosure
- `cargo-fuzz` + LLVM libFuzzer sanitizer instrumentation requires Linux/macOS targets and is **unavailable natively on Windows MSVC**. Bounded 15-second libFuzzer verification for all 6 targets (including `fuzz_bmff_parser`) runs remotely in `.github/workflows/fuzz.yml` (`ubuntu-latest`) upon push and is checked after publication in `github-publication-report.md`.
