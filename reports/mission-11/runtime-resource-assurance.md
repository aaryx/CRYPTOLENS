# Mission 11 BASTION — Runtime Resource Assurance Report (`M11-T24`, `M11-T25`)

- **Parser & Worker Admission Caps:**
  - Media container inspection bounded at `64 MiB` (`max_file_bytes`), `24,000,000` decoded pixels, `MAX_BMFF_BOXES`, `MAX_SAMPLE_TABLE_ENTRIES`, and `18,000` temporal frames.
  - Worker inbound validation rejects out-of-range media, PEM anchor, spatial proof JSON, or ONNX buffer payloads before WASM execution or tensor allocation.
  - Evidence bundle verification caps manifest `2 MiB`, single artifact `16 MiB`, cumulative bundle `32 MiB`, and artifact count `64`.
- **WebGPU Anti-Spoofing & Graceful Fallback:**
  - Software adapters (`Microsoft WARP`, `Google SwiftShader`, `llvmpipe`, `isFallbackAdapter=true`) are rejected cleanly (`is_software_renderer=true`, `hardware_accelerated_verified=false`) in `capabilities.ts` and `cryptolens-types` (`run_ts_security_tests.mjs` + `types_tdd.rs`).
- **Extension Footprint Optimization:** Pruned redundant `.asyncify` and `.jspi` ORT binaries (`-49.90%` unpacked size: `96.72 MiB -> 48.46 MiB`).
