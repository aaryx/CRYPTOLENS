---
name: cryptolens-media-parser-security
description: Use when designing, auditing, or fuzzing untrusted JPEG, PNG, WebP, or MP4/BMFF media parsers, decompression limits, integer overflow guards, or unsafe Rust/FFI boundaries in CRYPTOLENS.
license: MIT
compatibility: Rust/C/Python parser security; fuzzing with cargo-fuzz requires Linux/WSL (not native Windows).
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: parser-security
---

# CRYPTOLENS Media Parser Security

Hardens all untrusted media ingestion paths against malformed containers, integer overflows, decompression bombs, infinite loops, and memory-safety bugs.

## Scope Boundaries
- **In scope**: Bounded parsing of JPEG (APP/SOF/DHT/JUMBF), PNG (IHDR/tEXt/zTXt/iTXt/caBX), WebP (RIFF), and ISO-BMFF/MP4 (`ftyp`/`moov`/`uuid`/`meta`/`mdat`), integer overflow & allocation guards, decompression-bomb protection (`zTXt`/pixel dimension caps), parser timeouts/cancellation, `unsafe` Rust / FFI audit, and fuzz harness design.
- **Out of scope**: Semantic C2PA claim validation (use `cryptolens-c2pa-provenance`) and passive pixel anomaly analysis (use `cryptolens-image-forensics`).

## Required Prerequisites
- Explicit resource budget constants: `MAX_FILE_BYTES`, `MAX_IMAGE_WIDTH`, `MAX_IMAGE_HEIGHT`, `MAX_TOTAL_PIXELS`, `MAX_DECOMPRESSED_CHUNK_BYTES`, `MAX_JUMBF_DEPTH`, `MAX_PARSE_MS`.
- Prefer memory-safe Rust parsers (`image-rs/image`, pure-Rust decoders) over unhardened C/C++ FFI decoders on untrusted inputs.

## Step-by-Step Workflow
1. **Treat every input byte as hostile**: Never allocate based on untrusted header fields (`width * height * bpp`, chunk `length`, box `size`) without `checked_mul` and hard pre-allocation ceilings.
2. **Validate container framing before decoding**: Check magic bytes, box sizes (`size == 0` / `size == 1` 64-bit `largesize` / `size < header_len`), and monotonic offset progression to prevent infinite loops on zero-length boxes.
3. **Bound compressed metadata & chunks**: Cap `zTXt`/`iTXt` inflation ratios and JUMBF recursion depth before decompressing to stop zip/zlib bombs.
4. **Minimize & isolate `unsafe`/FFI**: Document `SAFETY` invariants for every `unsafe` block; prefer pure-Rust decoders or isolate unavoidable C codecs behind strict bounds checks.
5. **Enforce cancellation & time/memory budgets**: Run bounded chunked reads and enforce timeout/cancellation hooks across CLI and browser workers.
6. **Fuzz every parser entry point**: Write `cargo-fuzz` / `libfuzzer` targets (`harness-writing`, `cargo-fuzz` skills) seeded with valid + malformed JPEG/PNG/MP4 fixtures and run under ASan/UBSan in Linux/WSL.

## Security Considerations
- **Decompression bombs**: A 50KB PNG with `IHDR` `100000 x 100000` or compressed `zTXt` chunk can exhaust gigabytes of RAM if `MAX_TOTAL_PIXELS` is checked only *after* allocation.
- **BMFF box loops**: A 0-byte or negative/overflowing box size in MP4/JUMBF can trap a naive loop forever.
- **Platform fuzzing note**: `cargo-fuzz` / libFuzzer is not natively supported on Windows MSVC; execute fuzzing campaigns in WSL2/Linux (`cryptolens-reproducibility` environment note).

## Common Failure Cases
- **Unchecked arithmetic**: `u32` overflow in `width * height * 4` on 32-bit `wasm32` (`usize` is 32-bit!).
- **Trailing/hidden payload ambiguity**: Ignoring bytes after `EOI` (`0xFFD9`) or `IEND` when computing file vs pixel hashes.
- **Unbounded `Vec::with_capacity`**: Allocating directly from an attacker-controlled JUMBF box length header.

## Expected Output Format
- **Parser Security Checklist**: `format | parser_crate | resource_caps | checked_arithmetic | unsafe_ffi_count | fuzz_targets | platform_notes`

## Validation Requirements
- Unit tests for malformed headers, `width*height` overflow, zero-size BMFF boxes, truncated streams, and decompression-bomb headers.
- Property-based tests (`proptest`) + `cargo-fuzz` target definitions verified in Linux/WSL when fuzzing is executed.

## Authoritative Reference Index
- `image-rs/image`: https://github.com/image-rs/image
- Rust Fuzz Book: https://rust-fuzz.github.io/book/
- Trail of Bits skills: `cargo-fuzz`, `harness-writing`, `rust-review`, `address-sanitizer`.

## Positive Activation Examples
- "Audit our JUMBF/ISO-BMFF box walker for integer overflow and infinite-loop bugs on wasm32."
- "Write a cargo-fuzz harness and resource-cap spec for untrusted PNG zTXt chunks."

## Negative Activation Examples
- "Verify whether an X.509 certificate has a valid OCSP staple." -> Use `cryptolens-pki-trust-policy`.
- "Evaluate TruFor AUROC on CoMoFoD." -> Use `cryptolens-tamper-localization`.

## Cross-Skill Dependencies
- Requires: `rust-best-practices`, `rust-review`, `cargo-fuzz`, `harness-writing`, `sharp-edges`.
- Feeds into: `cryptolens-c2pa-provenance`, `cryptolens-image-forensics`, `cryptolens-video-forensics`.
