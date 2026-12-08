# WebAssembly C2PA Verification Feasibility Study (`M02-T16`)

## Scope and Objective

Evaluate whether CRYPTOLENS's Rust provenance engine (`cryptolens-types`, `cryptolens-policy`, `cryptolens-provenance`) using upstream `c2pa = "0.92.5"` (`default-features = false, features = ["rust_native_crypto"]`) compiles cleanly to `wasm32-unknown-unknown` and executes client-side C2PA verification inside a real Chromium browser without native FFI, server uploads, or network fetches.

## Build Artifact and Toolchain

- **Probe crate**: [experiments/wasm-c2pa-probe/](../../experiments/wasm-c2pa-probe/Cargo.toml) (`crate-type = ["cdylib"]`, `#![forbid(unsafe_code)]`)
- **Build command**: `wasm-pack build --target web --no-opt` (executed locally in `experiments/wasm-c2pa-probe/`)
- **Build tool**: `wasm-pack 0.14.0`, `wasm-bindgen`, `c2pa 0.92.5` (`rust_native_crypto`)
- **Compiled module**: `experiments/wasm-c2pa-probe/pkg/cryptolens_wasm_probe_bg.wasm`
- **Module size (unoptimized `--no-opt`)**: `7,896,880` bytes (~7.53 MiB raw; `--no-opt` disables `wasm-opt` due to environment absence of standalone `binaryen` `wasm-opt` / keeps debug size bounds visible — release optimization with `wasm-opt -Oz` or gzip/brotli transfer sizing remains open work for Mission 04)

## Browser Execution Evidence

- **Harness**: [run_browser_wasm_probe.py](../../experiments/wasm-c2pa-probe/run_browser_wasm_probe.py) + [index.html](../../experiments/wasm-c2pa-probe/index.html)
- **Browser**: Local Google Chrome headless (`--headless=new --disable-gpu --no-sandbox --virtual-time-budget=6000 --dump-dom`), exit code `0`
- **Artifact**: [wasm_probe_results.json](../../experiments/wasm-c2pa-probe/wasm_probe_results.json)
- **Tested fixtures (4/4 exact match against native `cryptolens-fixtures verify`)**:
  1. `03_signed_trusted_research.jpg` -> `primary_summary: "VERIFIED_PROVENANCE"`, `signer_trust: "TRUSTED_OFFLINE_UNCHECKED"`, `failure_codes: []`
  2. `24_modified_pixel_bytes.jpg` -> `primary_summary: "INVALID_PROVENANCE"`, `signer_trust: "TRUSTED_OFFLINE_UNCHECKED"`, `failure_codes: ["assertion.dataHash.mismatch"]`
  3. `05_untrusted_rogue_ca.jpg` -> `primary_summary: "UNTRUSTED_SIGNER"`, `signer_trust: "UNTRUSTED_SIGNER"`, `failure_codes: ["signingCredential.untrusted"]`
  4. `01_unsigned.jpg` -> `primary_summary: "NO_PROVENANCE"`, `signer_trust: "NOT_APPLICABLE"`, `failure_codes: []`

## Findings and Constraints

1. **Direct pure-Rust WASM feasibility `[VERIFIED]`**: Eliminating `default_http` and native OpenSSL in favor of `rust_native_crypto` allows `cryptolens-provenance`, `cryptolens-policy`, and `cryptolens-types` to compile unchanged for `wasm32-unknown-unknown` and run offline in Chromium.
2. **Trust anchor & clock injection `[VERIFIED]`**: `verify_c2pa_in_wasm` receives trust anchors as caller-supplied PEM text and uses deterministic explicit epoch timestamps cleanly without host filesystem or network access.
3. **WASM binary footprint & runtime limits `[LIMITATION]`**: Without `wasm-opt` size optimization, the `cdylib` WASM module is `7,896,880` bytes (~7.53 MiB), driven primarily by pure-Rust ASN.1/X.509/COSE/RSA/ECDSA/BMFF/JUMBF machinery compiled without `wasm-opt`. Video-scale BMFF verification and Web Worker streaming for Mission 04 extensions should benchmark `wasm-opt -Oz` and strict Web Worker memory caps (`memory.grow` ceilings).
4. **Native-vs-WASM scope `[LIMITATION]`**: Browser verification tested 4 representative JPEG cases cleanly; full 42-variant WASM execution, PNG fixtures, Web Worker non-blocking UX, and CSP header integration belong to Mission 04.
