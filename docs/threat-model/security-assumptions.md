# CRYPTOLENS Security Assumptions & Residual Risks

## 1. Explicit Trust Assumptions

1. **Host OS & Browser Integrity**: The local user's OS kernel, browser binary, and hardware execution environment are assumed uncompromised during verification.
2. **Capture-Time & CA Integrity**: Cryptographic provenance trust assumes capture hardware/software private keys and trusted CAs in the C2PA trust list have not been silently compromised (or compromises are published via updated trust lists/CRLs).
3. **Cryptographic Primitive Hardness**: Collision resistance of SHA-256/BLAKE3 and EUF-CMA security of Ed25519/ECDSA P-256/RSA-PSS are assumed under standard cryptographic assumptions.
4. **Statistical Detector Limits**: Passive computer-vision models and watermarks are assumed to be fallible statistical indicators subject to distribution shift and adaptive adversaries (`Saberi2023RobustnessLimits`).

## 2. Explicitly Out-of-Scope Scenarios

- Proving semantic/real-world truthfulness of staged scenes, satirical captions, or contextually misleading authentic photographs.
- Defending against a compromised local OS kernel or malicious browser extensions with universal debugging privileges.
- Detecting manipulations in media formats outside bounded supported parsers (unrecognized proprietary RAW containers).
- Guaranteeing legal admissibility or forensic chain-of-custody certification under any jurisdiction.

## 3. Residual Risks Carried Forward

1. **Offline Revocation Window**: In strict offline privacy mode, certificates revoked after the user's last trust-list/CRL sync remain indistinguishable from valid certificates (`REVOCATION_UNCHECKED_OFFLINE`).
2. **Adaptive Counter-Forensics**: Strong diffusion laundering or re-encoding can simultaneously strip C2PA manifests, erase watermarks, and suppress passive pixel traces (`ABSENT_PROVENANCE` + `INDETERMINATE`).
3. **Licensed Passive Model Availability**: Permissive OSS core builds cannot ship non-commercial research weights (e.g., TruFor), requiring either permissive-licensed replacements or explicit user-accepted research-only plugins.
4. **Transitive `rsa v0.9.10` Advisory (`RUSTSEC-2023-0071`)**: Upstream `c2pa 0.92.5` (`c2pa_raw_crypto 0.3.0`) pulls `rsa 0.9.10` (Marvin Attack). Non-production research signing uses `ES256` exclusively; verifying attacker-supplied RSA C2PA signatures inherits upstream library timing behavior until `c2pa` upgrades or removes `rsa 0.9.x`.
5. **Single Upstream Validator Basis**: Both `cryptolens-provenance` (native Rust / WASM) and `c2patool`/`c2pa-python` execute `c2pa-rs 0.92.5`; CRYPTOLENS bounds ingestion before `c2pa-rs` and enforces independent `cryptolens-policy` normalization, rather than implementing a clean-room alternate JUMBF/COSE decoder.
6. **Cross-Decoder JPEG Non-Identity (`M03-T14`)**: Lossy JPEG IDCT rounding differs deterministically between Rust `zune-jpeg` (`0.4.x`, bit-identical across Native Rust & Browser WASM: `sha256:7e3464d4...`) and Python Pillow (`libjpeg-turbo`). JPEG spatial commitments bind explicitly to `canonical_profile_id = "rgba8-exif-baked-zune-jpeg-v1"`, while `"rgba8-exif-baked-lossless-v1"` provides exact cross-decoder byte parity for PNGs across Native Rust, WASM, and Python.
7. **Spatial Merkle Scope Limit**: Exact cryptographic spatial commitments detect 1-bit pixel changes after committing (`INV-SP-01..09`), but cannot tolerate benign lossy JPEG recompression, resizing, or cropping (`UNKNOWN_REGION` / `UNSUPPORTED_GEOMETRY`), and tile-level mismatches localize to grid tile coordinates `(row, col)` rather than sub-tile pixel silhouettes.
8. **Watermark Capacity, Ambiguity & Transplantation (`M04-T04`, `M04-T12`)**: TrustMark Variant Q carries 61 net application bits in `BCH_5` (4-bit version + 9-bit namespace + 48-bit random locator = locator pointer only, not a cryptographic hash or signature). Embedded watermarks do not stop adversarial transplantation onto forged backgrounds (`16/16` tiles mismatched under spatial check in `M04-T12`), nor do missing watermarks prove manipulation (`INV-WM-02`).
9. **Resolution-Dependent Decoder Logit Margin Attenuation (`M04-T12`)**: Controlled scaling revealed TrustMark Variant Q median `mean_abs_logit` drops from `11.158` (`256x256`) and `11.762` (`512x512`) to `6.499` (and `5.856` on another cover seed) at `1024x1024` despite `0.0` BER under `BCH_5`, narrowing separation above the `5.794` calibration threshold on larger high-resolution captures.
10. **Browser WebGPU Hardware Acceleration Availability (`M04-T13`)**: Headless Chromium probe (`145.0.7632.116` on Windows 11 with RTX 3050 Laptop GPU) confirmed `wasm_supported=true`, `wasm_simd_probe=true`, and `webgpu_api_present=true`, yet `adapter_acquired=false` (WebGPU adapter unavailable in headless environment); Mission 04 inference therefore remains CPU-verified (`CPUExecutionProvider` ONNX Runtime), with browser WebGPU inference parity still `[UNVERIFIED]` on hardware GPU.
11. **Passive Forensic Benign-Edit False Positives & Whole-Synthetic Blind Spots (`M05-T11`, `M05-T12`)**: Across the disjoint `pilot_eval` corpus (`n=48` non-synthetic + `n=2` `fully_synthetic`), calibrated passive detectors produced `16.7%..41.7%` false positives on benign edits, TruFor flagged `0/2` uniformly generated `fully_synthetic` captures, and `5 deg` affine rotation elevated authentic TruFor scores from `0.268` to `0.816`. Passive detectors provide heuristic statistical signals only (`Rule 8`).
12. **Passive ONNX Footprint & Chromium Headless WebGPU Constraint (`M05-T13`)**: Native `trufor-research-v1` takes `~5.82s` warm median at `384x512` (`275.7 MB`), while permissive `safire-encoder-v1` + `decoder` (`388.7 MB` ONNX combined) takes `~18.9s`–`74.0s` on CPU at `1024x1024` (`grid_side=6`), making unquantized ViT-B impractical inside 32-bit browser WASM linear memory on `8 GB` systems. `HeadlessChrome/158.0.0.0` confirmed `wasmExecOk=true` and `adapterAcquired=false`, leaving interactive hardware WebGPU parity `[UNVERIFIED]` until Mission 06.
13. **Retained Upstream RustSec Advisories (`M05-T01`)**: `RUSTSEC-2026-0662` (`p521`/`ecdsa`) was patched in `Cargo.lock` (`ecdsa v0.17.1`, `p521 v0.14.1`); `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono`), and `RUSTSEC-2024-0370` (`proc-macro-error`) remain un-suppressed upstream dependencies in `deny.toml` (`c2pa 0.92.5` / `c2pa_raw_crypto 0.3.0`).


