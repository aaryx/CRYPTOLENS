# CRYPTOLENS Technical Learning Resource Index

> Verification rule (Mission 00 Section 12): Only verified accessible resources and observed video titles/URLs are listed. Unaccessible video IDs or transcripts are explicitly marked rather than summarized from memory.

## 1. Official Technical Guides & Documentation (Verified Accessible)

| Resource | Organization | URL | Priority | Relevance to CRYPTOLENS |
|---|---|---|---|---|
| Content Authenticity Learning Hub & Signing Guide | CAI / Adobe | https://learn.contentauthenticity.org/ & https://learn.contentauthenticity.org/signing-your-first-asset | High | Core C2PA asset lifecycle, manifest structure, soft bindings |
| C2PA Technical Specifications | C2PA | https://spec.c2pa.org/ | Critical | Normative JUMBF, COSE, hard/soft binding, `trustListURI` rules |
| ONNX Runtime Web Tutorials | Microsoft | https://onnxruntime.ai/docs/tutorials/web/ | High | WebGPU vs. WASM SIMD/threads EP, worker offloading |
| The Rust Fuzz Book | Rust Fuzz WG | https://rust-fuzz.github.io/book/ | High | `cargo-fuzz` / libFuzzer parser harness design (Linux/WSL2) |
| Trail of Bits Testing Handbook | Trail of Bits | https://github.com/trailofbits/testing-handbook | High | Property testing, coverage, ASan, Wycheproof, constant-time testing |
| Chrome Extensions MV3 Docs | Google Chrome | https://developer.chrome.com/docs/extensions/ | High | MV3 permissions, CSP `wasm-unsafe-eval`, service workers, offscreen docs |

## 2. Video Lectures & Presentations

| Title | Presenter / Channel | Date / Event | URL | Status & Notes | Priority |
|---|---|---|---|---|---|
| *OnnxRuntime Web* | Devang Patel | Web AI Summit 2026 | https://www.youtube.com/watch?v=Em8E3HzYxuM | **Title/Speaker Verified** via search index; transcript/timestamps not locally extracted in Mission 00 | High |
| *(Unresolved Video Seed)* | Unknown | Unknown | https://www.youtube.com/watch?v=93LaTq-dB2A | **UNAVAILABLE / UNINDEXED**: Did not resolve to an active indexed YouTube video during 2026-12-07 search; title & summary intentionally omitted | N/A |
| Content Authenticity Initiative Video Portal | CAI / Santiago Lyon, Andy Parsons | Ongoing | https://www.youtube.com/@contentauthenticity | Official CAI channel covering provenance workflows & `c2patool` | Medium |
| IEEE Computer Society / S&P Archive | IEEE CS | Annual | https://www.youtube.com/@IEEEComputerSociety | Hosts IEEE S&P provenance & media security talks (e.g., PhotoProof / VerITAS sessions) | Medium |
| RustConf Official Talks | Rust Foundation | Annual | https://www.youtube.com/@RustConf | Memory-safe parsing, FFI boundaries, WASM systems talks | Medium |
| Chrome for Developers | Google Chrome | Ongoing | https://www.youtube.com/@ChromeDevs | WebGPU, WASM, and Manifest V3 extension architecture talks | Medium |
| Hany Farid Digital Forensics Lectures | Prof. Hany Farid (UC Berkeley) | Academic / Dartmouth AI | Search: "Hany Farid Creating, Weaponizing, and Detecting Deep Fakes" | Foundational digital forensics & counter-forensic limits (exact static watch IDs not extracted without redirect resolution) | High |

## 3. Technical Engineering References

- **Forensically Photo Forensics Suite** (`https://29a.ch/photo-forensics/`): Reference browser-local implementations of ELA, clone detection, noise analysis, and PCA.
- **CAI Soft Binding API** (`https://developer.adobe.com/cai-soft-binding-api/`): Specification for perceptual/watermark soft-binding manifest lookup and privacy considerations.
- **provcheck** (`https://provcheck.app/` / `https://github.com/CreativeMayhemLtd/provcheck`): Rust offline C2PA + ATProto DID + neural watermark cross-check implementation.
