# CRYPTOLENS Mission 03 — Fuzzing, Property Testing & Spatial Mutation Assurance Report (`M03-T15`)

**Primary Skills:** `cargo-fuzz`, `harness-writing`, `mutation-testing`, `property-based-testing`, `cryptolens-media-parser-security`, `verification-before-completion`

## 1. Platform Boundary Disclosure (`libfuzzer-sys` / ASan vs Local Deterministic Mutation)

- Native `cargo-fuzz` + `libfuzzer-sys` + AddressSanitizer requires a Linux libFuzzer target; on the Windows 11 host (where the existing broken WSL2 Debian distribution remains untouched per operational safety rules), live coverage-guided fuzzing remains **BLOCKED ON HOST**.
- **Linux CI Readiness**: Added two new spatial harnesses in [fuzz/Cargo.toml](../../fuzz/Cargo.toml) alongside the three Mission 02 harnesses:
  - `fuzz_spatial_canonical` ([fuzz_spatial_canonical.rs](../../fuzz/fuzz_targets/fuzz_spatial_canonical.rs)): exercises bounded PNG/JPEG decode, EXIF baking, and tile commitment construction on untrusted bytes.
  - `fuzz_spatial_proof` ([fuzz_spatial_proof.rs](../../fuzz/fuzz_targets/fuzz_spatial_proof.rs)): deserializes and validates arbitrary `SpatialProofBundle` structures against bounded verification rules.
- **Explicit Distinction**: Deterministic byte/JSON mutation testing and `proptest` property checks provide strong regression and invariant assurance under `#![forbid(unsafe_code)]`, **not** equivalent coverage-guided instrumentation (which executes in Linux CI).

## 2. Deterministic Bounded Parser & Proof Mutation Endurance (`5,000` Executions)

- **Harness:** `deterministic_5000_spatial_parser_and_proof_mutations_never_panic` in [spatial_properties_and_fuzz.rs](../../crates/cryptolens-spatial/tests/spatial_properties_and_fuzz.rs).
- **Seed & Operations (`0x5A17_9921_CAFE_BEEF`):**
  - `2,500` mutated PNG container executions (truncations at PRNG-selected cutoffs + bit/byte flips).
  - `2,500` mutated `SpatialProofBundle` JSON + audit-path structure mutations (flipping `SiblingSide::L`/`R`, corrupting JSON serialization).
- **Observed Result:** All `5,000` bounded inputs returned clean structured `Result` / `INVALID_PROOF` states with **`0` panics**, **`0` uncontrolled allocations**, and **`clean_accepted_broken_proofs == 0`** (`0.80s` runtime in `cryptolens-spatial`).

## 3. Property-Based Security Invariant Tests (`proptest`)

- `proptest_determinism_coordinate_tree_size_and_root_only_invariants` (`48` randomized grid geometries across width `16..64`, height `16..64`, tile `8..32`):
  - Determinism across repeated `build_commitment` calls.
  - Leaf swap invalidates full root verification whenever differing leaf hashes exist (`invalid_proof_count == tree_size`, `mismatched_coords` empty).
  - Single queried selective proof yields `authenticated_tile_count == 1` and `unknown_tile_count == tree_size - 1`.
  - Flipping candidate pixel 0 in `ROOT_ONLY` sets `root_only_broken_unlocalizable = true` and preserves `mismatched_coords == []`.
- Plus `proptest_geometry_and_reference_binding` in [spatial_tdd.rs](../../crates/cryptolens-spatial/tests/spatial_tdd.rs).

## 4. Iterative 32-Mutant Spatial Security Assurance (`32/32` Killed = `100.0%`)

- Executed targeted spatial mutation campaign ([spatial-mutation-results.json](spatial-mutation-results.json)) covering 32 security-critical branches across `merkle.rs` (`MUT-SP01..11`), `localize.rs` (`MUT-SP12..20`), `canonical.rs` (`MUT-SP21..25`), `spatial_c2pa.rs` (`MUT-SP26..28`), and `reconcile.rs` (`MUT-SP29..32`):
  - **Initial baseline run:** `15/32` killed (`46.88%`) — revealed real test-assertion blind spots on symmetric domain/header hashes, uniform-subtree sibling flips (`SiblingSide`), empty-path root-as-leaf forgery, OOB single-leaf tree index, `RootOnly` unknown painting, broken C2PA reference rejection, and `ROOT_ONLY_BROKEN_UNLOCALIZABLE` policy output.
  - **Remediation:** Added `spatial_comprehensive.rs`, `spatial_reconciliation_tests.rs`, and hardened `spatial_c2pa_tests.rs` cleanly.
  - **Re-run after hardening (`#1669` -> `#1701`):** **`32/32` killed (`100.0%`, `0` survived)**.
