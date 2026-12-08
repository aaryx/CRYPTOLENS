# CRYPTOLENS Linux/WSL2 `cargo-fuzz` Configuration (`M02-T13`)

**Platform Constraint:** `libfuzzer-sys` / ASan (`cargo-fuzz`) requires a Linux x86_64/arm64 environment with Rust nightly toolchain and LLVM Sanitizers; it is **BLOCKED** natively on Windows MSVC (`D:\` broken WSL2 Debian installation left untouched per non-destructive policy).

## Running on Linux / Provisioned WSL2 / Docker CI

```bash
rustup install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run --manifest-path fuzz/Cargo.toml fuzz_ingestion -- -max_total_time=300
cargo +nightly fuzz run --manifest-path fuzz/Cargo.toml fuzz_c2pa_adapter -- -max_total_time=300
cargo +nightly fuzz run --manifest-path fuzz/Cargo.toml fuzz_reconcile -- -max_total_time=300
```

## Targets Covered
1. `fuzz_ingestion`: Bounded JPEG/PNG magic, extension mismatch, IHDR/SOF pixel-bomb bounds, chunk/segment offset framing.
2. `fuzz_c2pa_adapter`: Untrusted stream JUMBF extraction, COSE/CBOR decoding, validation status normalization, bounded provenance graph traversal.
3. `fuzz_reconcile`: JSON deserialization (`EvidenceRecord[]`) + deterministic reconciliation invariants.
