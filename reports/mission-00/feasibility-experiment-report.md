# CRYPTOLENS Mission 00 Feasibility Experiment Report

- **Date**: 2026-12-07
- **Script**: `experiments/feasibility/run_feasibility.py`
- **Raw Output**: `experiments/feasibility/feasibility_results.json`
- **Notice**: These isolated checks validate environmental capabilities and conceptual invariants only; they do **not** constitute a completed CRYPTOLENS verification engine.

## Feasibility Check Ledger

| Check ID | Description | Exact Command / Runner | Tool Version | Input Artifact SHA-256 | Exit Code | Actual Observed Outcome | Status |
|---|---|---|---|---|---|---|---|
| `FC-01` | Verify Rust compiler & Cargo | `where.exe rustc` | N/A | N/A | `1` | `Could not find files for the given pattern(s).` | **FAIL** |
| `FC-02` | Compile trivial native Rust executable | N/A (skipped) | N/A | N/A | `null` | Blocked by `FC-01` (`rustc` & MSVC `cl.exe` missing) | **NOT RUN** |
| `FC-03` | Verify WASM target (`wasm32-unknown-unknown`) | N/A (skipped) | N/A | N/A | `null` | Blocked by `FC-01` (`rustup` / `wasm-pack` missing) | **NOT RUN** |
| `FC-04` | Inspect legitimate unsigned sample PNG | Pillow `13.0.0` + `ffprobe 9.0.2` on `sample_unsigned.png` | Pillow `13.0.0`, ffprobe `9.0.2` | `37472fbb831799b9597b3b1f51307c64633c3f0e0e2b46518bd44b6b0e333875` | `0` | `size=369B`, `has_c2pa_marker=False`, `128x128 rgb24` verified | **PASS** |
| `FC-05` | Inspect official signed C2PA fixture with `c2patool` | `where.exe c2patool` | N/A | N/A | `1` | `c2patool` binary not installed locally | **BLOCKED** |
| `FC-06` | Cross-verify sample file SHA-256 hash | `openssl.exe dgst -sha256 sample_unsigned.png` vs Python `hashlib` | OpenSSL `3.5.5`, Python `3.14.3` | `37472fbb831799b9597b3b1f51307c64633c3f0e0e2b46518bd44b6b0e333875` | `0` | Exact SHA-256 match across OpenSSL and Python | **PASS** |
| `FC-07` | Spatial Merkle hashing, permutation, collage, & `ROOT_ONLY` limits | `.venv\Scripts\python.exe -m pytest experiments/feasibility/test_spatial_merkle_concept.py -v` | pytest `9.2.0`, hypothesis `6.170.32` | Test script | `0` | `4 passed in 0.96s` (single-bit localization, `ROOT_ONLY` unlocalizable assertion, tile swap & cross-image collage rejection, domain separation) | **PASS** |
| `FC-08` | Probe browser WebAssembly & WebGPU availability | `python probe_browser.py` (`http://127.0.0.1`) | Chrome `158.0.8127.108`, Playwright `1.64.1` | N/A | `0` | `wasm: true`; default headless WebGPU `requestAdapter() == null`; `--enable-unsafe-webgpu` yielded `SwiftShader` software adapter (`has_f16: false`, `maxBufferSize: 1 GiB`) | **PASS** (WASM) / **NO HW GPU** |
| `FC-09` | Safe ONNX metadata inspection & CPU execution | `onnx.load(..., load_external_data=False)` + `onnxruntime` | onnx `1.23.2`, onnxruntime `1.32.0` | `fc97453afac2c3c65b46f4ed12224f8e6a6ba94408c52c54325354051109040f` | `0` | `ir=14`, `opset=17`, `providers=['CPUExecutionProvider']`, `out=[[2.75, 0.0]]` | **PASS** |
| `FC-10` | Skill validation, routing suite, & Gravitas doctor | `validate_skills.py` + `test_skill_activation.py` + `doctor.py` | Python `3.14.3`, Gravitas `4.0.0` | `skills.lock.json` | `0` | `71/71` static skill checks PASS; `12/12` routing scenarios PASS; `gravitas_core_detected: true` | **PASS** |

## Reproducibility Instructions

```powershell
D:\Project\CRYPTOLENS\.venv\Scripts\python.exe D:\Project\CRYPTOLENS\experiments\feasibility\run_feasibility.py
D:\Project\CRYPTOLENS\.venv\Scripts\python.exe -m pytest D:\Project\CRYPTOLENS\experiments\feasibility\test_spatial_merkle_concept.py -v
```
