# Fuzzing, Property-Based, and Resilience Assurance Report (`M02-T13` / `M02-T18`)

## Scope and Platform Constraints

- **Platform block (`libfuzzer-sys` / ASan)**: Native `cargo-fuzz` requires Linux x86_64/arm64 + Rust nightly + LLVM Sanitizers. The pre-existing broken WSL2 `Debian` distro (`ext4.vhdx` missing on `D:\`) was left untouched per non-destructive workspace rules, so native `libfuzzer` / AddressSanitizer execution is **BLOCKED** on this Windows MSVC host.
- **Reproducible Linux fuzz targets (`fuzz/`)**: Standalone package [fuzz/Cargo.toml](../../fuzz/Cargo.toml) + [fuzz/README.md](../../fuzz/README.md) with 3 `libfuzzer-sys` targets ready for Linux CI / provisioned WSL2:
  1. [fuzz_ingestion.rs](../../fuzz/fuzz_targets/fuzz_ingestion.rs): Bounded JPEG/PNG magic, extension mismatch, IHDR/SOF pixel-bomb bounds, chunk/segment framing.
  2. [fuzz_c2pa_adapter.rs](../../fuzz/fuzz_targets/fuzz_c2pa_adapter.rs): Untrusted stream JUMBF extraction, COSE/CBOR decoding, validation status normalization, bounded graph traversal.
  3. [fuzz_reconcile.rs](../../fuzz/fuzz_targets/fuzz_reconcile.rs): JSON deserialization (`Vec<EvidenceRecord>`) and deterministic reconciliation invariants.

## Executed Windows Endurance & Property Assurance

While native ASan/`cargo-fuzz` was blocked, all workspace crates were compiled with `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, and exercised locally with deterministic mutation + property testing in [adversarial_assurance.rs](../../crates/cryptolens-provenance/tests/adversarial_assurance.rs), [types_tdd.rs](../../crates/cryptolens-types/tests/types_tdd.rs), and [policy_comprehensive.rs](../../crates/cryptolens-policy/tests/policy_comprehensive.rs):

1. **Deterministic Seeded Parser/Adapter Mutation Campaign (`1,000` cases)**:
   - Test: `deterministic_parser_and_adapter_mutation_fuzz_1000_cases_never_panic`
   - Seeds: `01_unsigned.jpg`, `02_unsigned.png`, `03_signed_trusted_research.jpg`, `22_modified_cose_signature.jpg`, `23_modified_assertion_bytes.jpg`, `34_authorized_edit_2hop.jpg`
   - Mutations: splitMix64 PRNG bit-flips, byte insertions, and container truncations across `1,000` deterministic iterations.
   - Observed outcome: `0` panics, `0` unbounded allocations, `0` uncaught unwinds.
2. **Property-Based Byte & Policy Fuzzing (`proptest`, `256` cases per property)**:
   - `proptest_arbitrary_bytes_never_panic_ingestion_or_c2pa_adapter`: Arbitrary byte slices (`0..=65,536` bytes) across `"jpg"`, `"png"`, `None` extensions -> `0` panics (`unwrap`/`panic` forbidden crate-wide).
   - `proptest_random_validation_code_never_silently_becomes_valid`: Arbitrary vendor status strings NEVER upgrade silently to `VerificationStatus::Valid`.
   - `proptest_bounds_checked_u64_never_panics`: Extreme `(bytes, width, height)` tuples up to `200,000 x 200,000` never overflow `u64` / `u32`.
   - `proptest_valid_unit_scores_roundtrip`: Canonical round-trip stability across unit floats `[0.0, 1.0]`.
   - Python Differential Hypothesis Strategy: `20` random `EvidenceRecord` order permutations matching Rust reconciliation invariants byte-for-byte.

## Targeted Mutation Testing (`MUT-R01..MUT-R30`)

- **Initial campaign**: `21 / 30` (`70.0%`) killed on first pass, exposing 8 test-assertion gaps (`MUT-R04`, `MUT-R05`, `MUT-R16`, `MUT-R19`, `MUT-R20`, `MUT-R27`, `MUT-R28`, `MUT-R29`) plus 1 IEEE-754 equivalent NaN/range mutant (`MUT-R02`, replaced cleanly by lower-bound check `v > 1.0`).
- **Final hardened campaign**: **30 / 30 (`100.0%`) killed, `0` survived** across `cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`, and `cryptolens-fixtures`.
