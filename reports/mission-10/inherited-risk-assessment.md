# Mission 10 Inherited Risk & Advisory Assessment (`M10-T02`)

**Date:** 2026-12-14  
**Base Commit:** `ed333c1584869a1a7bf812d17e1b7dbb4e311ea4`  

---

## 1. Transitive RustSec Advisory Trace

| Advisory | Crate & Version | Severity / Class | Dependency Path (`cargo tree -i`) | CRYPTOLENS Reachability & Status |
|---|---|---|---|---|
| **RUSTSEC-2023-0071** | `rsa 0.9.10` | `5.9` Medium (Marvin timing side-channel) | `rsa 0.9.10 <- c2pa_raw_crypto 0.3.0 <- c2pa 0.92.5 <- cryptolens-provenance 0.2.0` | `c2pa 0.92.5` is the latest crates.io release and pins `c2pa_raw_crypto 0.3.0` (`rsa = '^0.9.10'`). CRYPTOLENS uses ES256 for test/creator signing (`SigningAlg::Es256`), never RSA private decryption or RSA signing directly; however arbitrary untrusted RSA public verification or transitive crate presence cannot be ignored. Retained **UNSUPPRESSED** in `deny.toml` & `security.yml` -> **blocks unconditional production release certification**. |
| **RUSTSEC-2026-0543** | `chrono 0.4.45` | Warning (Unmaintained) | Direct/transitive via `c2pa` | No fixed upgrade available in crates.io lock; retained transparently. |
| **RUSTSEC-2024-0370** | `proc-macro-error 1.0.4` | Warning (Unmaintained) | Build-time proc-macro dependency | Compile-time only; no runtime attack surface; retained transparently. |

## 2. Carried-Forward Scientific & Platform Risks

1. **Hardware WebGPU (`RR-M09-02`):** Unverified in automated/headless environments; runtime capability probe uses WASM CPU/SIMD fallback deterministically and forbids SwiftShader/WARP spoofing.
2. **Compact Neural Tamper Localizer (`RR-M09-03`, `M10-T26` revised phrasing):** No qualifying compact (`<50 MB`), permissively licensed (`MIT`/`Apache-2.0`), pretrained pixel-level tamper localization ONNX checkpoint was identified within our documented search scope. Classical ELA + Noise residuals remain default; `SAFIRE` (`CC-BY-4.0`) and `TruFor` (`Nonprofit Research Only`) remain strictly external/opt-in.
3. **Benign Video Confounders (`RR-M09-06`):** `benign_static_hold`, bitrate scaling, and fade transitions trigger statistical residual review indicators (`0.9375` on static hold in M09 confirmatory). Mission 10 separates warning severity tiers cleanly without changing held-out M09 thresholds.
4. **External `ffmpeg`/`ffprobe` Runtime (`RR-M09-04`):** CLI & Python bounded decoding invoke user-installed system `ffmpeg`/`ffprobe` (`shell=False`, blocked URI schemes) without bundling GPL binaries. Browser workspace uses Rust BMFF demuxing + WebCodecs without FFmpeg.
