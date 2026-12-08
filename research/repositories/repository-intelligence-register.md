# CRYPTOLENS Repository Intelligence Register

All 28 inspected open-source repositories with exact commit SHAs verified via `gh api` on **2026-12-07** (`microsoft/onnxruntime` noted separately due to temporary GitHub 404/restoration incident).

| Repo | Purpose | Language | Latest Commit | Verified License | Build / Platform Notes | Security & Maintenance Risks | Recommended Role |
|---|---|---|---|---|---|---|---|
| `contentauth/c2pa-rs` | Official Rust C2PA SDK | Rust | `f2d94bd6c210` | `Apache-2.0 OR MIT` | Rust + native OpenSSL/crypto backend; WASM subset | Complex JUMBF/BMFF parser surface; track security advisories | **Dependency** (core C2PA verifier) |
| `contentauth/c2patool` | Official C2PA CLI | Rust | `400ee683674c` | `Apache-2.0` | Rust binary | Reference validator; useful for oracle differential tests | **Benchmark / Reference Oracle** |
| `contentauth/c2pa-js` | Official JS/WASM C2PA SDK | TypeScript/WASM | `c4af8f55c366` | `MIT` | Node / Browser WASM | Browser parity reference | **Reference** (browser C2PA) |
| `contentauth/c2pa-python` | Official Python C2PA bindings | Python/Rust | `26ef6359b41e` | `Apache-2.0` | Python wheels | Useful for Python research harness | **Benchmark / Reference** |
| `c2pa-org/specifications` | Normative C2PA spec source | HTML/Ascidoc | `d936d1f0af33` | `CC-BY-4.0` | Docs | Authoritative protocol ground truth | **Reference Spec** |
| `CreativeMayhemLtd/provcheck` | Offline C2PA + ATProto DID + WM verifier | Rust | `18247aa26c37` | `Apache-2.0` | Rust CLI + GUI (`v1.5.0`) | Direct competitor; strict `WATERMARK_LICENSE_POLICY.md` | **Competitor & Reference** |
| `grip-unina/TruFor` | RGB + Noiseprint++ tamper localization | Python/PyTorch | `ae54475df6f4` | **Nonprofit / Research Only** | PyTorch + CUDA/CPU | **License prohibits commercial/permissive bundling**; `.pth` pickle weights | **Research Benchmark Only (Excluded from OSS bundle)** |
| `scu-zjz/IMDLBenCo` | Standardized IMDL benchmark suite | Python/PyTorch | `d9f35b368297` | `CC-BY-4.0` (code) | PyTorch | Underlying datasets carry stricter NC/no-redistribute licenses | **Benchmark Protocol Reference** |
| `vpsg-research/LIDMark` | Landmark-identity facial watermark | Python/PyTorch | `dc52fa4a3363` | `Apache-2.0` (code) | PyTorch | Face-domain proactive watermark; verify weight terms separately | **Reference / Optional Benchmark** |
| `adobe/trustmark` | Universal image watermarking | JS/Python | `4c60b9fdb412` | **Custom Adobe Notice** (verify exact `LICENSE` text before distribution) | Python/JS/ONNX | Custom license requires explicit legal check before OSS bundling | **Reference / Benchmark (Verify License)** |
| `facebookresearch/watermark-anything` | Localized multi-bit watermarking (WAM) | Python/PyTorch | `2c08af04d037` | `MIT` (code; check per-weight dataset terms) | PyTorch | White-box removal/transplantation risks; proactive only | **Research Benchmark** |
| `facebookresearch/videoseal` | Open video/image watermarking | Python/PyTorch | `f12875a9b5e7` | `MIT` | PyTorch | Check memory limits on 4GB VRAM / 8GB RAM | **Research Benchmark** |
| `facebookresearch/omnisealbench` | Watermark evaluation suite | Python | `bd141394a0df` | `CC-BY-NC-4.0` | PyTorch | **Non-commercial license** | **Benchmark Reference Only** |
| `microsoft/onnxruntime` | Cross-platform ONNX inference + WebGPU/WASM | C++/TS | *GitHub 404 on 2026-12-07* (PyPI `1.32.0` active) | `MIT` (via PyPI/npm metadata) | C++ / Python / JS (`onnxruntime-web`) | Monitor repo restoration & supply-chain advisories | **Dependency** (via pinned PyPI/npm wheels) |
| `pykeio/ort` | Safe Rust bindings to ONNX Runtime | Rust | `2092bf40d070` | `Apache-2.0` | Rust + ORT dynamic/static lib | Native binary distribution complexity on Windows/Linux | **Candidate Dependency** |
| `sonos/tract` | Pure-Rust ONNX/NNEF inference engine | Rust | `b51b141961f8` | `Apache-2.0 OR MIT` | Pure Rust (native + WASM) | Limited opset coverage vs. ORT; strong security/WASM story | **Candidate Dependency** |
| `image-rs/image` | Pure-Rust image codecs | Rust | `e70e9fe5073f` | `Apache-2.0 OR MIT` | Pure Rust | Must enforce `Limits` against decompression bombs | **Dependency** |
| `gfx-rs/wgpu` | Cross-platform WebGPU / native GPU | Rust | `45dcc65b4462` | `Apache-2.0 OR MIT` | Rust / WASM | High complexity; only needed if custom shaders required | **Reference / Deferred** |
| `wasm-bindgen/wasm-bindgen` | Rust <-> JS/WASM FFI | Rust | `81cfc668408f` | `Apache-2.0 OR MIT` | Rust `wasm32` | Standard WASM bridge; beware `usize` 32-bit limits | **Dependency** |
| `rustsec/rustsec` | Rust advisory database & `cargo-audit` | Rust | `83bc6b284399` | `Apache-2.0 OR MIT` | Rust CLI | Essential CI supply-chain gate | **Dev Security Tool** |
| `EmbarkStudios/cargo-deny` | Crate license, ban & advisory linter | Rust | `ad2e4bfa0993` | `Apache-2.0 OR MIT` | Rust CLI | Enforces license allowlist in CI | **Dev Security Tool** |
| `rust-fuzz/cargo-fuzz` | LibFuzzer wrapper for Rust | Rust | `bf2fc668dafd` | `Apache-2.0 OR MIT` | **Linux/WSL2 only** (unsupported native Windows) | Blocked locally until WSL2 repaired | **Dev Security Tool (WSL2/CI)** |
| `proptest-rs/proptest` | Property-based testing for Rust | Rust | `70cf37d46b7d` | `Apache-2.0 OR MIT` | Pure Rust | Ideal for Merkle/JUMBF/policy invariants | **Dev Test Dependency** |
| `C2SP/wycheproof` | Cryptographic edge-case test vectors | Go/JSON | `c0cfeee06548` | `Apache-2.0` | JSON KAT vectors | Essential for ECDSA/Ed25519/RSA malleability tests | **Test Vector Suite** |
| `trailofbits/testing-handbook` | Security testing methodologies | Docs | `768209e84e80` | `CC-BY-4.0` | Docs | Guidance for fuzzing, ASan, coverage | **Reference** |
| `udaysharmadev/Gravitas` | Reliability harness for coding agents | Python | `91300d175fcd` | `MIT` | Python 3.9+ | Installed Core + CLI (`4.0.0`) | **Workflow Harness** |
| `RustCrypto/signatures` | Pure-Rust signature traits/crates | Rust | `0ab1a176075a` | `Apache-2.0 OR MIT` | Pure Rust | Audit constant-time notes per crate | **Candidate Dependency** |
| `briansmith/ring` | BoringSSL-derived Rust crypto | Rust/Asm | `b287c58f1dc2` | `ISC / Apache-2.0` | Requires C/Asm build (`cl.exe` on Windows) | Harder cross-compile to `wasm32` without `ring` workarounds | **Candidate Dependency** |
